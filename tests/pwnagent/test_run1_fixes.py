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
        # Rule of 1-ene-2027: nothing applied and a rejection (not acceptance)
        # earns the one correction call; the second reply carries nothing, so
        # no action is applied and the turn still ends "all actions rejected".
        llm = FakeLLMClient(
            [
                _fenced_response([{"action": "ask_human", "question": "which user?", "task_id": task_id}]),
                json.dumps({"actions": []}),
            ]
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
                LLMResponse(
                    text=json.dumps({"actions": []}), provider="fake", model="fake-1"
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
    async def test_ask_human_on_task_with_a_sending_mark_is_applied(self, make_env):
        """A ``sending`` pending is a request mark, not a wait on a person: the
        orchestrator's ask_human is applied instead of rejected."""
        env = await make_env()
        task_id = await _task(env)
        await _in_progress(
            env,
            task_id,
            pending={
                "kind": "sending",
                "sending": True,
                "call": {"id": "c1", "name": "repeater_send", "arguments": {}},
            },
        )
        llm = FakeLLMClient(
            [_fenced_response([{"action": "ask_human", "question": "which user?", "task_id": task_id}])]
        )

        result = await run_orchestrator_turn(
            env.deps, llm, run_id=env.run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
        )

        assert (result.rejected, [a.action for a in result.applied]) == ((), ["ask_human"])
        task = (await env.pwnagent.get_task(task_id)).item
        assert task["status"] == "awaiting_human"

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
        from pwnproxy.ai.llm.config import LLMSettings, ProviderSettings

        loop = SpecialistLoop(
            service=env.pwnagent,
            agents=env.agents,
            get_scope=lambda: SCOPE,
            llm=fake,
            registry=registry,
            limits=LoopLimits(),
            # Route the fixture's `fake/model-1` pin through the
            # OpenAI-compatible service (D1 row 4); FakeLLMClient never talks
            # to the network.
            llm_settings=LLMSettings(
                provider=None,
                fallback_chain=[],
                openai=ProviderSettings(
                    model="fake-1",
                    api_key="sk-test-openai-0000000000",
                    base_url="https://fake.invalid/api/v1",
                    model_ids="prefixed",
                ),
                anthropic=ProviderSettings(model="claude-3-5-haiku-latest", api_key=None),
                ollama=ProviderSettings(model="llama3.2"),
            ),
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


# ── F8: findings in the orchestrator digest ──────────────────────────────────


def _finding_row(finding_id: int, **overrides) -> dict:
    """A stored finding row as FindingStorage.list returns it (public_row_dict)."""
    row = {
        "id": finding_id,
        "scanner": "sqli",
        "url": f"https://example.com/api/orders/{finding_id}?token=SECRET-QUERY-{finding_id}",
        "method": "GET",
        "param_name": "id",
        "param_location": "query",
        "technique": "boolean",
        "severity": "high",
        "confidence": "tentative",
        "payload": "' OR 1=1--",
        "evidence": "SECRET-EVIDENCE-TEXT",
        "timestamp": "2026-12-30T00:00:00+00:00",
        "extra": {"k": "v"},
        "request_data": {"headers": {"Cookie": "SECRET-COOKIE"}},
        "response_data": {"body": "SECRET-RESPONSE-BODY"},
        "triage_score": None,
        "triage_verdict": None,
        "triage_method": None,
        "triage_reason": None,
        "cvss_vector": None,
        "cvss_score": None,
        "cvss_severity": None,
        "occurrences": 1,
        "last_seen": "2026-12-30T00:00:00+00:00",
    }
    row.update(overrides)
    return row


class TestF8FindingsInDigest:
    def test_confirmed_findings_come_first_and_show_only_safe_fields(self):
        findings = (
            _finding_row(1, url="https://example.com/p1?x=1"),
            _finding_row(2, url="https://example.com/p2?x=1", confidence="confirmed", severity="critical"),
            _finding_row(3, url="https://example.com/p3?x=1", triage_verdict="true_positive"),
        )
        parsed = json.loads(build_digest(_pure_inputs(findings=findings)))

        # Confirmed (confidence or triage true_positive) first, newest first;
        # the tentative one last.
        assert parsed["findings"] == [
            {"id": 3, "scanner": "sqli", "method": "GET", "url": "https://example.com/p3",
             "severity": "high", "confidence": "tentative", "triage_verdict": "true_positive"},
            {"id": 2, "scanner": "sqli", "method": "GET", "url": "https://example.com/p2",
             "severity": "critical", "confidence": "confirmed", "triage_verdict": None},
            {"id": 1, "scanner": "sqli", "method": "GET", "url": "https://example.com/p1",
             "severity": "high", "confidence": "tentative", "triage_verdict": None},
        ]
        assert "omitted_findings" not in parsed

    def test_no_secret_field_reaches_the_digest(self):
        findings = (_finding_row(1),)
        rendered = build_digest(_pure_inputs(findings=findings))

        for forbidden in ("payload", "evidence", "request_data", "response_data", "extra",
                          "SECRET-COOKIE", "SECRET-RESPONSE-BODY", "SECRET-EVIDENCE-TEXT",
                          "SECRET-QUERY-1", "' OR 1=1--"):
            assert forbidden not in rendered

    def test_rows_capped_at_ten_with_remainder_counted(self):
        # Tiny values so the byte cap does not bind: 10 rows of ~100 bytes fit
        # in 1024 bytes, the 11th is over the row cap, not over bytes.
        findings = tuple(
            {"id": i, "scanner": "s", "method": "G", "url": "h", "severity": "h",
             "confidence": "c", "triage_verdict": "tp"}
            for i in range(1, 16)
        )
        parsed = json.loads(build_digest(_pure_inputs(findings=findings)))

        assert len(parsed["findings"]) == 10
        assert parsed["omitted_findings"] == 5
        # Newest first (highest id) after the confirmed-first ranking (all
        # true_positive here, so all confirmed).
        assert [r["id"] for r in parsed["findings"]] == [15, 14, 13, 12, 11, 10, 9, 8, 7, 6]

    def test_section_bytes_capped_and_remainder_counted(self):
        from pwnproxy.services.pwnagent import orchestrator as orchestrator_module

        long_path = "/" + "p" * 115
        findings = tuple(_finding_row(i, url=f"https://example.com{i}{long_path}") for i in range(1, 11))
        parsed = json.loads(build_digest(_pure_inputs(findings=findings)))

        section = json.dumps(parsed["findings"], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        assert len(parsed["findings"]) < 10
        assert len(section) <= orchestrator_module.DIGEST_FINDINGS_MAX_BYTES
        assert parsed["omitted_findings"] == 10 - len(parsed["findings"])

    def test_without_findings_the_key_is_an_empty_list(self):
        parsed = json.loads(build_digest(_pure_inputs()))

        assert parsed["findings"] == []
        assert "omitted_findings" not in parsed

    def test_digest_stays_within_the_hard_byte_cap_with_many_findings(self):
        findings = tuple(_finding_row(i, url=f"https://example.com/{'x' * 100}{i}") for i in range(1, 30))
        messages = tuple(
            {"author": "person-1", "kind": "text", "body": f"m{i}:" + "y" * 290} for i in range(20)
        )
        rendered = build_digest(_pure_inputs(findings=findings, messages=messages))

        assert len(rendered.encode("utf-8")) <= DIGEST_MAX_BYTES

    def test_rules_guidance_names_findings_as_saved_facts(self):
        from pwnproxy.services.pwnagent.orchestrator import _RULES_GUIDANCE

        lowered = _RULES_GUIDANCE.lower()
        assert "findings" in lowered
        assert "confirmed" in lowered
        assert "validated again" in lowered

    @pytest.mark.asyncio
    async def test_collect_reads_findings_through_the_deps_reader(self, make_env):
        env = await make_env()
        seen: list[int] = []

        async def reader(limit: int) -> tuple[list[dict], int]:
            seen.append(limit)
            return [_finding_row(1, confidence="confirmed")], 7

        deps = OrchestratorDeps(
            pwnagent=env.pwnagent,
            hunt=env.hunt,
            agents=env.agents,
            get_scope=lambda: SCOPE,
            list_findings=reader,
        )
        inputs = await collect_digest_inputs(
            deps, run_id=env.run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
        )
        parsed = json.loads(build_digest(inputs))

        assert seen == [10]
        assert [r["id"] for r in parsed["findings"]] == [1]
        assert parsed["findings"][0]["confidence"] == "confirmed"
        # 7 stored, 1 shown: the 6 never read because of the limit are omitted too.
        assert parsed["omitted_findings"] == 6

    @pytest.mark.asyncio
    async def test_collect_without_reader_renders_empty_findings(self, make_env):
        env = await make_env()
        inputs = await collect_digest_inputs(
            env.deps, run_id=env.run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
        )

        assert json.loads(build_digest(inputs))["findings"] == []


    def test_trim_order_findings_go_after_summaries_and_candidates(self):
        """F8 trim order: lessons, old messages, terminal tasks, summaries,
        candidates, findings, remaining messages, open tasks.

        A cap just above the five protected messages' size forces every
        earlier stage to run without touching them: old messages go, the
        terminal task goes, its summary goes, the candidate goes, and only
        then do the findings drop. The five protected messages stay intact
        while a finding row is already being dropped.
        """
        import pwnproxy.services.pwnagent.orchestrator as orchestrator
        from pwnproxy.services.pwnagent.orchestrator import DIGEST_MAX_BYTES

        def _digest_with(findings, messages, cap):
            assert cap <= DIGEST_MAX_BYTES
            original = orchestrator.DIGEST_MAX_BYTES
            orchestrator.DIGEST_MAX_BYTES = cap
            try:
                return build_digest(_pure_inputs(
                    findings=tuple(findings),
                    messages=tuple(messages),
                    tasks=(
                        {
                            "id": "t-open-1",
                            "title": "open task",
                            "status": "in_progress",
                            "priority": 50,
                            "role": ROLE,
                            "host": "example.com",
                            "question": "q",
                            "summary": "S" * 200,
                        },
                        {
                            "id": "t-done-1",
                            "title": "done task",
                            "status": "done",
                            "priority": 50,
                            "role": ROLE,
                            "host": "example.com",
                            "question": "q",
                            "summary": "D" * 200,
                        },
                    ),
                    candidates=(
                        {"id": "c1", "status": "proposed", "hypothesis": "H" * 200},
                    ),
                ))
            finally:
                orchestrator.DIGEST_MAX_BYTES = original

        many_findings = [_finding_row(i, url=f"https://example.com/p{i}") for i in range(1, 10)]
        messages = [
            {"author": "person-1", "kind": "text", "body": "m" * 300} for _ in range(14)
        ]

        # 3400 bytes: all four stages before findings have fired and the
        # findings are the only section that lost rows. The section cap
        # (1024 bytes for 7 rows) is what trims, not the global cap.
        # (Was 3200 before F11: the never-trimmed `variety` section adds
        # ~171 bytes, so 3400 restores the same margin; the trim order and
        # the section cap are unchanged.)
        tight = _digest_with(many_findings, messages, 3400)
        parsed = json.loads(tight)
        assert len(tight.encode("utf-8")) <= 3400
        assert parsed["omitted_candidates"] == 1
        assert parsed["candidates"] == []
        assert parsed["omitted_tasks"] == 1
        assert [t["id"] for t in parsed["tasks"]] == ["t-open-1"]
        assert "summary" not in parsed["tasks"][0]
        assert parsed["omitted_messages"] == 9
        assert len(parsed["messages"]) == 5
        assert parsed["omitted_findings"] == 2
        assert len(parsed["findings"]) == 7

        # A little tighter still: findings keep dropping while the five
        # protected messages are still all there. (Was 2700 before F11; the
        # never-trimmed `variety` section adds ~171 bytes, so 2900 keeps the
        # same margin with 3 findings left.)
        tighter = json.loads(_digest_with(many_findings, messages, 2900))
        assert tighter["omitted_findings"] == 6
        assert len(tighter["findings"]) == 3
        assert len(tighter["messages"]) == 5


# ── F8 with a REAL FindingStorage on temporary SQLite ────────────────────────


async def _real_findings_env(tmp_path):
    """Temporary scanner SQLite with the REAL FindingStorage, table created."""
    from pwnproxy.shared.findings.storage import FindingStorage

    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'scanner.db').as_posix()}")
    storage = FindingStorage(engine)
    await storage.create_table()
    return engine, storage


async def _insert_finding(storage, **columns) -> int:
    from pwnproxy.shared.findings.storage import FindingORM

    defaults = {
        "scanner": "sqli",
        "url": "https://example.com/api/x",
        "method": "GET",
        "severity": "high",
        "confidence": "tentative",
        "triage_verdict": None,
        "payload": "SECRET-PAYLOAD",
        "evidence": "SECRET-EVIDENCE",
        "request_data": {"headers": {"Cookie": "SECRET-COOKIE"}},
        "response_data": {"body": "SECRET-BODY"},
    }
    defaults.update(columns)
    if not defaults.get("fingerprint"):
        defaults["fingerprint"] = (
            f"fp-{defaults['url']}-{defaults['confidence']}-{defaults['triage_verdict']}"
        )
    async with storage._factory() as session:
        row = FindingORM(**defaults)
        session.add(row)
        await session.commit()
        return int(row.id)


class TestF8RealFindingStorage:
    @pytest.mark.asyncio
    async def test_two_old_confirmed_beat_twelve_new_tentative(self, tmp_path):
        engine, storage = await _real_findings_env(tmp_path)
        try:
            confirmed_ids = [
                await _insert_finding(
                    storage, url=f"https://example.com/sqli/{i}",
                    confidence="confirmed", severity="critical",
                )
                for i in (1, 2)
            ]
            for i in range(12):
                await _insert_finding(
                    storage, url=f"https://example.com/jwt/{i}",
                    scanner="jwt", confidence="tentative",
                )

            rows, total = await storage.digest_rows(10)

            assert total == 14
            assert [r["id"] for r in rows[:2]] == list(reversed(confirmed_ids))
            assert len(rows) == 10
            # Only the seven digest columns are read, never the secret ones.
            expected_keys = sorted([
                "id", "scanner", "method", "url", "severity", "confidence", "triage_verdict",
            ])
            assert [sorted(r) for r in rows] == [expected_keys] * 10

            parsed = json.loads(build_digest(
                _pure_inputs(findings=tuple(rows), findings_total=total)
            ))
            assert [r["id"] for r in parsed["findings"][:2]] == list(reversed(confirmed_ids))
            # 14 stored; the section cap keeps 7 (1024 bytes), so 7 are
            # omitted -- the 4 never read by the limit plus the 3 trimmed.
            assert len(parsed["findings"]) == 7
            assert parsed["omitted_findings"] == 14 - len(parsed["findings"])
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_confirmed_plus_false_positive_does_not_rank_first(self, tmp_path):
        engine, storage = await _real_findings_env(tmp_path)
        try:
            triaged_fp = await _insert_finding(
                storage, url="https://example.com/a", confidence="confirmed",
                triage_verdict="false_positive",
            )
            tentative = await _insert_finding(storage, url="https://example.com/b")
            rows, _total = await storage.digest_rows(10)

            assert [r["id"] for r in rows] == [tentative, triaged_fp]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_true_positive_verdict_counts_as_confirmed(self, tmp_path):
        engine, storage = await _real_findings_env(tmp_path)
        try:
            tp = await _insert_finding(
                storage, url="https://example.com/a", confidence="tentative",
                triage_verdict="TRUE_POSITIVE",
            )
            newer = await _insert_finding(storage, url="https://example.com/b")
            rows, _total = await storage.digest_rows(10)

            assert [r["id"] for r in rows] == [tp, newer]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_no_findings_is_empty(self, tmp_path):
        engine, storage = await _real_findings_env(tmp_path)
        try:
            assert await storage.digest_rows(10) == ([], 0)
        finally:
            await engine.dispose()

# ── F9: replay is cited by task_id; get_task shows what was sent ─────────────


_REPLAY_TASK_ROW = {
    "id": "t-rep-1",
    "type": "repeater",
    "status": "completed",
    "progress": 1,
    "total": 1,
    "error": None,
    "created_at": "2026-12-30T00:00:00+00:00",
    "completed_at": "2026-12-30T00:00:01+00:00",
    "config": {
        "source": "replay_flow",
        "flow_id": 4,
        "method_sent": "DELETE",
        "url_sent": "https://example.com/api/orders/11",
        "session_flow_id": 8,
        "raw_request": "DELETE http://example.com/ HTTP/1.1\r\nCookie: s=SECRET",
        "cookies": "SECRET",
    },
    "result": {
        "status_code": 200,
        "headers": {"set-cookie": "s=SECRET", "content-type": "text/plain"},
        "body": "x" * 3000,
        "duration_ms": 3.1,
    },
}


class TestF9ReplayParamsAndCitation:
    @pytest.mark.asyncio
    async def test_get_task_projects_a_replay_to_what_was_sent(self):
        api = _FakeApi().queue("GET", "/api/v1/tasks/", ApiReply(200, _REPLAY_TASK_ROW))
        result = await _run_tool(_registry(api), "get_task", task_id="t-rep-1")
        payload = json.loads(result.content)

        assert payload["id"] == "t-rep-1"
        assert payload["config"] == {
            "source": "replay_flow",
            "flow_id": 4,
            "method_sent": "DELETE",
            "url_sent": "https://example.com/api/orders/11",
            "session_flow_id": 8,
        }
        assert payload["result"] == {
            "status_code": 200,
            "body": ("x" * 1200) + "...[truncated 1800 chars]",
            "duration_ms": 3.1,
        }
        assert "SECRET" not in result.content
        assert "headers" not in payload["result"]

    def test_replay_flow_args_accept_session_flow_id(self):
        registry = build_tool_registry(_FakeApi(), wait_s=0, poll_s=1, sleep=_no_sleep)
        args_model = registry["replay_flow"].args_model

        assert args_model(flow_id=1, session_flow_id=8).session_flow_id == 8
        with pytest.raises(ValueError):
            args_model(flow_id=1, session_flow_id=0)

    def test_replay_flow_description_says_task_id_cites_and_flow_id_is_template(self):
        registry = build_tool_registry(_FakeApi(), wait_s=0, poll_s=1, sleep=_no_sleep)
        description = registry["replay_flow"].spec().description.lower()

        assert "task_id" in description
        assert "template" in description
        assert "session_flow_id" in description

    def test_get_task_description_names_the_replay_fields(self):
        registry = build_tool_registry(_FakeApi(), wait_s=0, poll_s=1, sleep=_no_sleep)
        description = registry["get_task"].spec().description.lower()

        assert "method_sent" in description
        assert "url_sent" in description
        assert "session_flow_id" in description
        assert "template" in description


# ── F10: another flow's session, never shown ─────────────────────────────────


class TestF10SessionFlowTool:
    @pytest.mark.asyncio
    async def test_replay_flow_forwards_session_flow_id_and_returns_it(self):
        api = _FakeApi().queue(
            "POST",
            "/api/v1/repeater/replay-flow",
            ApiReply(
                200,
                {
                    "task_id": "t-rep-2",
                    "status_code": 200,
                    "headers": {},
                    "body": "ok",
                    "body_truncated": False,
                    "elapsed_ms": 2.0,
                    "url_sent": "https://example.com/api/orders/11",
                    "method_sent": "POST",
                    "session_flow_id": 8,
                },
            ),
        )
        result = await _run_tool(
            _registry(api), "replay_flow", flow_id=4, path="/api/orders/11", session_flow_id=8
        )
        sent = api.calls[0][3]
        payload = json.loads(result.content)

        assert sent == {"flow_id": 4, "path": "/api/orders/11", "session_flow_id": 8}
        assert payload["session_flow_id"] == 8
        assert payload["task_id"] == "t-rep-2"

    def test_redaction_message_names_session_flow_id_and_the_default_session(self):
        from pwnproxy.services.pwnagent.loop import REDACTED_ARGUMENTS_ERROR

        assert REDACTED_ARGUMENTS_ERROR == (
            "error: saved arguments were redacted; call the tool again without credentials. "
            "To use another identity, call replay_flow again with session_flow_id set to a flow "
            "captured with that session; without session_flow_id the session of the original "
            "flow is used"
        )


# ── F11: variety of failure classes in the digest ────────────────────────────


_ALL_CLASSES = [
    "access_control",
    "misconfiguration",
    "injection",
    "xss",
    "authentication",
    "ssrf",
    "file_handling",
    "business_logic",
    "information_disclosure",
]


def _variety_task(
    index: int,
    *,
    title: str,
    role: str = "api-audit",
    hypothesis: str | None = None,
    request: str | None = None,
    status: str = "done",
) -> dict:
    """One task row shaped like the service item ``list_tasks`` returns."""
    row: dict = {
        "id": f"{index:08d}-0000-4000-8000-000000000000",
        "run_id": "run-1",
        "role": role,
        "host": "juice.test",
        "title": title,
        "status": status,
        "priority": 50,
        "summary": None,
    }
    if hypothesis is not None:
        row["hypothesis"] = hypothesis
    if request is not None:
        row["request"] = request
    return row


class TestF11VarietyInDigest:
    @pytest.mark.asyncio
    async def test_seventy_four_idor_tasks_are_all_counted_even_when_tasks_are_trimmed(
        self, make_env
    ):
        """The digest trims old tasks; the variety count never loses one."""
        env = await make_env()
        for i in range(74):
            created = await env.pwnagent.create_task(
                env.run_id,
                title=f"IDOR on /api/BasketItems/{i} of another user",
                role="api-audit",
                created_by="agent:orchestrator",
                host="juice.test",
            )
            await env.pwnagent.patch_task(created.item["id"], status="in_progress")
            await env.pwnagent.patch_task(created.item["id"], status="done")
        for title, role in (
            ("SQL injection in /rest/products/search", "api-audit"),
            ("Reflected XSS in the search box", "web-vulns"),
            ("JWT signature not verified", "api-audit"),
        ):
            created = await env.pwnagent.create_task(
                env.run_id,
                title=title,
                role=role,
                created_by="agent:orchestrator",
                host="juice.test",
            )
            await env.pwnagent.patch_task(created.item["id"], status="in_progress")
            await env.pwnagent.patch_task(created.item["id"], status="done")

        inputs = await collect_digest_inputs(
            env.deps, run_id=env.run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
        )
        parsed = json.loads(build_digest(inputs))

        assert parsed["variety"] == {
            "tested": {"access_control": 74, "injection": 1, "xss": 1, "authentication": 1},
            "untested": [
                "misconfiguration",
                "ssrf",
                "file_handling",
                "business_logic",
                "information_disclosure",
            ],
        }
        assert sum(parsed["variety"]["tested"].values()) == 77
        # The tasks section DID trim: variety still has every task.
        assert len(parsed["tasks"]) < 74
        assert parsed["omitted_tasks"] > 0

    @pytest.mark.asyncio
    async def test_empty_run_has_no_tested_classes_and_every_class_untested(self, make_env):
        env = await make_env()
        inputs = await collect_digest_inputs(
            env.deps, run_id=env.run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
        )
        parsed = json.loads(build_digest(inputs))

        assert parsed["variety"] == {"tested": {}, "untested": _ALL_CLASSES}

    def test_variety_classes_keep_the_exact_precedence_order(self):
        """The order is load-bearing: it is derived from the vocabulary keys."""
        from pwnproxy.services.pwnagent.task_variety import (
            _VOCABULARY,
            VARIETY_CLASSES,
        )

        assert list(VARIETY_CLASSES) == _ALL_CLASSES
        assert tuple(_VOCABULARY) == VARIETY_CLASSES

    @pytest.mark.asyncio
    async def test_triage_and_report_tasks_do_not_inflate_a_class(self, make_env):
        env = await make_env()
        for title, role in (
            ("IDOR on /api/BasketItems/9 of another user", "api-audit"),
            ("Triage candidate: IDOR in basket", "triage-finder"),
            ("Report: IDOR in basket", "pentest-report"),
            ("Recon of the host: IDOR surface", "pentest-discovery"),
        ):
            await env.pwnagent.create_task(
                env.run_id,
                title=title,
                role=role,
                created_by="agent:orchestrator",
                host="juice.test",
            )

        inputs = await collect_digest_inputs(
            env.deps, run_id=env.run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
        )
        parsed = json.loads(build_digest(inputs))

        assert parsed["variety"]["tested"] == {"access_control": 1}
        assert sum(parsed["variety"]["tested"].values()) == 1

    def test_spanish_and_english_titles_classify_the_same(self):
        from pwnproxy.services.pwnagent.task_variety import classify_task

        spanish = classify_task(
            {
                "title": "Escalada de privilegios: otro usuario lee la cesta ajena",
                "hypothesis": "Un usuario normal alcanza datos de otra cuenta",
            }
        )
        english = classify_task(
            {
                "title": "Privilege escalation: another user reads the basket",
                "hypothesis": "A normal user reaches another account's data",
            }
        )
        spanish_split = classify_task({"title": "Inyección de comandos en el parámetro sort"})
        english_split = classify_task({"title": "Command injection in the sort parameter"})
        spanish_accent = classify_task({"title": "XSS reflejado en la búsqueda"})
        english_accent = classify_task({"title": "Reflected XSS in the search"})

        assert [
            spanish,
            english,
            spanish_split,
            english_split,
            spanish_accent,
            english_accent,
        ] == [
            "access_control",
            "access_control",
            "injection",
            "injection",
            "xss",
            "xss",
        ]

    def test_partial_words_do_not_match(self):
        from pwnproxy.services.pwnagent.task_variety import classify_task

        # idor inside "corridor"/"vidor"; xss inside "xsss"; "SQLinjection"
        # has no whole word; "cookies" IS a whole word (not a negative).
        assert [
            classify_task({"title": "Check the corridor lighting"}),
            classify_task({"title": "The vidor endpoint is slow"}),
            classify_task({"title": "The xsss legend"}),
            classify_task({"title": "SQLinjection without a space"}),
            classify_task({"title": "Una cestaa de prueba"}),
            classify_task({"title": ""}),
        ] == ["other", "other", "other", "other", "other", "other"]

    def test_a_task_naming_two_classes_counts_once(self):
        from pwnproxy.services.pwnagent.task_variety import classify_task

        task = {
            "title": "IDOR with SQL injection in /api/items/3",
            "hypothesis": "the token is reused and the session is weak",
            "request": "GET /api/items/3 with ?id=3' OR 1=1",
        }
        counted = classify_task(task)

        assert counted == "access_control"

    def test_task_text_in_hypothesis_or_request_classifies_the_task(self):
        from pwnproxy.services.pwnagent.task_variety import classify_task

        # Titles and hypotheses classify; other fields (not title, hypothesis
        # or request) are ignored on purpose.
        assert [
            classify_task({"title": "Check the search", "hypothesis": "SQL injection may be present"}),
            classify_task({"title": "Check the endpoint", "SSRF": "open redirect"}),
            classify_task({"title": "Check the endpoint", "hypothesis": "stale session cookie"}),
            classify_task({"title": "Check something odd"}),
        ] == ["injection", "other", "authentication", "other"]

    def test_the_request_text_is_read_too(self):
        from pwnproxy.services.pwnagent.task_variety import classify_task

        assert [
            classify_task(
                {
                    "title": "Probe the catalog",
                    "request": "GET /rest/products?q=1' AND 1=1 -- sql injection probe",
                }
            ),
            classify_task(
                {
                    "title": "Probe the download",
                    "request": "GET /download?file=../../ etc value for path traversal",
                }
            ),
            classify_task(
                {
                    "title": "Probe the metadata reach",
                    "request": "GET /redirect?next=http://169.254.169.254/latest/meta-data/ SSRF probe",
                }
            ),
        ] == ["injection", "file_handling", "ssrf"]

    # ── F11, revised classification (real titles of the first run) ───────────

    def test_real_title_authorization_by_object_with_session_b_is_access_control(self):
        from pwnproxy.services.pwnagent.task_variety import classify_task

        assert classify_task(
            {
                "title": (
                    "Auditar autorización por objeto en GET /rest/basket/{id} con sesión B "
                    "sobre el basket de la sesión A"
                )
            }
        ) == "access_control"

    def test_real_title_authorization_of_cart_with_login_in_request_stays_access_control(self):
        from pwnproxy.services.pwnagent.task_variety import classify_task

        # The title names the class: a stray "login"/"sesión" in the request
        # never turns it into authentication.
        assert classify_task(
            {
                "title": "Revisar autorización de carrito y pedidos en juice.test:3000",
                "request": "GET /rest/basket/1 con el login de la sesión A",
            }
        ) == "access_control"

    def test_real_title_control_de_propiedad_is_access_control(self):
        from pwnproxy.services.pwnagent.task_variety import classify_task

        assert classify_task(
            {"title": "Auditar control de propiedad en direcciones, pedidos y reseñas"}
        ) == "access_control"

    def test_real_title_extra_fields_is_business_logic(self):
        from pwnproxy.services.pwnagent.task_variety import classify_task

        assert classify_task(
            {
                "title": (
                    "Auditar campos extra aceptados en POST /api/Users/ "
                    "(role, deluxeToken, lastLoginIp)"
                )
            }
        ) == "business_logic"
        assert classify_task(
            {"title": "Audit extra fields accepted in POST /api/Users/ (role, deluxeToken)"}
        ) == "business_logic"

    def test_real_title_registration_login_and_session_is_authentication(self):
        from pwnproxy.services.pwnagent.task_variety import classify_task

        assert classify_task({"title": "Analizar flujos de registro, login y sesión"}) == (
            "authentication"
        )

    def test_title_wins_over_a_hypothesis_naming_another_class(self):
        from pwnproxy.services.pwnagent.task_variety import classify_task

        assert classify_task(
            {
                "title": "Probar SQLi en GET /rest/products/search?q=",
                "hypothesis": "un atacante con el id de otro usuario lee sus pedidos",
            }
        ) == "injection"

    def test_title_wins_over_a_request_naming_another_class(self):
        from pwnproxy.services.pwnagent.task_variety import classify_task

        assert classify_task(
            {
                "title": "Probar SQLi en GET /rest/products/search?q=",
                "request": "GET /rest/products/search?q=1' AND 1=1 -- cross-tenant probe",
            }
        ) == "injection"

    def test_title_fitting_no_class_falls_through_to_hypothesis_then_request(self):
        from pwnproxy.services.pwnagent.task_variety import classify_task

        assert [
            classify_task(
                {
                    "title": "Probe the search",  # names no weakness
                    "hypothesis": "SQL injection may be present",
                    "request": "GET /?id=1' OR '1'='1",
                }
            ),
            classify_task(
                {
                    "title": "Probe the search",
                    "hypothesis": "SQL injection may be present",
                    "request": "GET /?next=http://169.254.169.254/",
                }
            ),
            classify_task(
                {
                    "title": "Probe the endpoint",
                    "hypothesis": "the field is accepted",
                    "request": "GET /?q=1 -- SSRF probe",
                }
            ),
            classify_task(
                {
                    "title": "Probe the endpoint",
                    "hypothesis": "nada concreto",
                    "request": "GET /?q=1 -- SSRF probe",
                }
            ),
        ] == ["injection", "injection", "ssrf", "ssrf"]

    def test_the_pwnproxy_role_never_counts(self):
        from pwnproxy.services.pwnagent.task_variety import task_variety

        assert task_variety(
            [
                {"title": "IDOR en /api/BasketItems/1", "role": "pwnproxy"},
                {"title": "Mapear la aplicación Juice Shop", "role": "pwnproxy"},
                {"title": "Mapear el JavaScript de la aplicación", "role": "pwnproxy"},
            ]
        ) == {"tested": {}, "untested": _ALL_CLASSES}

    def test_a_bare_resource_or_action_is_other_not_a_failure_class(self):
        from pwnproxy.services.pwnagent.task_variety import classify_task

        # "cestas", "carrito", "basket", "cart" and "enumeración" alone name a
        # resource or an action, not a weakness class; the same action with
        # the word that makes it a class ("user enumeration") does count.
        assert [
            classify_task({"title": "Listar cestas y carrito"}),
            classify_task({"title": "Enumerar cestas"}),
            classify_task({"title": "List the baskets and the cart"}),
            classify_task({"title": "User enumeration on the signup flow"}),
        ] == ["other", "other", "other", "authentication"]

    def test_host_header_injection_is_misconfiguration_not_injection(self):
        from pwnproxy.services.pwnagent.task_variety import VARIETY_CLASSES, classify_task

        assert "misconfiguration" in VARIETY_CLASSES
        assert [
            classify_task({"title": "Probar host header injection en /api"}),
            classify_task({"title": "Host header injection on the login flow"}),
        ] == ["misconfiguration", "misconfiguration"]

    def test_open_redirect_is_misconfiguration_not_ssrf(self):
        from pwnproxy.services.pwnagent.task_variety import classify_task

        assert classify_task({"title": "Buscar open redirect en /login"}) == (
            "misconfiguration"
        )
        assert classify_task({"title": "Redirección abierta en el parámetro next"}) == (
            "misconfiguration"
        )

    def test_adversarial_long_input_stays_linear(self):
        import time

        from pwnproxy.services.pwnagent.task_variety import task_variety

        # Repeating words that start every vocabulary entry but never finish
        # one as a whole word: catastrophic backtracking would blow this up.
        hostile = " ".join(["xsss", "idorx", "sqliq", "corss"] * 4000)
        tasks = [
            {"title": hostile, "hypothesis": hostile, "request": hostile, "role": "api-audit"}
            for _ in range(5)
        ]
        started = time.perf_counter()
        result = task_variety(tasks)
        elapsed = time.perf_counter() - started

        assert result["tested"] == {"other": 5}
        assert elapsed < 2.0

    def test_the_variety_section_survives_the_worst_case_byte_cap(self):
        tasks = tuple(
            _variety_task(
                i,
                title=f"IDOR on /api/BasketItems/{i} of another user with a long tail " + "t" * 200,
                hypothesis="h" * 2048,
                request="r" * 2048,
                status="proposed",
                role="api-audit",
            )
            for i in range(60)
        )
        messages = tuple(
            {"author": "person-1", "kind": "text", "body": f"m{i:02d}:" + "y" * 290} for i in range(20)
        )
        inputs = _pure_inputs(
            tasks=tasks,
            messages=messages,
            goal="G" * 2048,
            candidates=tuple(
                {
                    "id": i,
                    "status": "proposed",
                    "shared_key": f"k{i}",
                    "hypothesis": "h" * 200,
                }
                for i in range(10)
            ),
            findings=tuple(
                {
                    "id": i,
                    "scanner": "sqli",
                    "method": "GET",
                    "url": "https://example.com/" + "p" * 100,
                    "severity": "high",
                    "confidence": "confirmed",
                    "triage_verdict": "true_positive",
                }
                for i in range(10)
            ),
            findings_total=10,
        )

        text = build_digest(inputs)
        parsed = json.loads(text)

        assert len(text.encode("utf-8")) <= DIGEST_MAX_BYTES
        assert parsed["variety"] == {"tested": {"access_control": 60}, "untested": _ALL_CLASSES[1:]}

    def test_the_rules_guidance_states_the_variety_rule(self):
        from pwnproxy.services.pwnagent.orchestrator import _RULES_GUIDANCE

        flat = " ".join(_RULES_GUIDANCE.split())
        assert "`variety`" in flat
        assert "`untested` lists the classes with zero tasks" in flat
        assert "Confirming a finding is not a reason to keep going with the same class" in flat
        assert "Do not create a task for a class that does not apply to the target" in flat
        assert "A person's instruction" in flat
        assert "`run.goal` comes before this rule" in flat
        assert "`untested` is a rough guide" in flat
        assert "not a claim that the target was or was not tested" in flat

    def test_the_rules_guidance_states_the_class_cap_and_focus_reason(self):
        from pwnproxy.services.pwnagent.orchestrator import _RULES_GUIDANCE

        flat = " ".join(_RULES_GUIDANCE.split())
        assert "once the run has 10 counted tasks" in flat
        assert "past 40 % is refused unless it carries a non-empty `focus_reason`" in flat
        assert "max 500 bytes" in flat


# ── F11: the class cap (code enforces the spread) ────────────────────────────


def _cap_tasks(counts: dict[str, int], *, role: str = "api-audit") -> list[dict]:
    """One task per class count, titled so ``classify_task`` sees the class."""
    titles = {
        "access_control": "IDOR on /api/orders/{i} of another user",
        "injection": "SQL injection in /api/search?q={i}",
        "xss": "Reflected XSS in the search box {i}",
        "authentication": "JWT signature not verified {i}",
        "ssrf": "SSRF through the URL parameter {i}",
        "file_handling": "Path traversal in /files/{i}",
        "business_logic": "Price manipulation on the coupon {i}",
        "information_disclosure": "Verbose error leaks a stack trace {i}",
        "misconfiguration": "CORS misconfiguration on /api/{i}",
    }
    tasks: list[dict] = []
    index = 0
    for name, count in counts.items():
        for _ in range(count):
            tasks.append(
                _variety_task(index, title=titles[name].format(i=index), role=role)
            )
            index += 1
    return tasks


class TestF11ClassCap:
    def test_nine_tasks_never_apply_the_cap(self):
        from pwnproxy.services.pwnagent.task_variety import class_cap_refusal

        tasks = _cap_tasks({"access_control": 9})

        assert class_cap_refusal(
            tasks,
            role="api-audit",
            title="IDOR on /api/orders/10 of another user",
        ) is None

    def test_exactly_40_percent_after_the_new_task_passes_and_above_is_refused(self):
        """9 of 24 -> 10 of 25 = 0.40 exactly (allowed); 10 of 24 -> 11 of 25 is refused."""
        from pwnproxy.services.pwnagent.task_variety import class_cap_refusal

        at = _cap_tasks({"access_control": 9, "injection": 15})
        assert class_cap_refusal(
            at, role="api-audit", title="IDOR on /api/orders/99 of another user"
        ) is None

        over = _cap_tasks({"access_control": 10, "injection": 14})
        assert class_cap_refusal(
            over, role="api-audit", title="IDOR on /api/orders/99 of another user"
        ) == (
            "class cap: 10 of 24 tasks already test access_control "
            "(adding one more would pass 40 %). "
            "Create a task of another class first (untested: misconfiguration, "
            "xss, authentication, ssrf, file_handling, business_logic, "
            "information_disclosure), or pass a non-empty focus_reason to create "
            "this task anyway."
        )

    def test_no_untested_class_left_lets_the_task_pass(self):
        from pwnproxy.services.pwnagent.task_variety import class_cap_refusal

        tasks = _cap_tasks(
            {
                "access_control": 10,
                "misconfiguration": 1,
                "injection": 1,
                "xss": 1,
                "authentication": 1,
                "ssrf": 1,
                "file_handling": 1,
                "business_logic": 1,
                "information_disclosure": 1,
            }
        )
        assert class_cap_refusal(
            tasks, role="api-audit", title="IDOR on /api/orders/99 of another user"
        ) is None

    def test_non_testing_role_and_other_class_pass(self):
        from pwnproxy.services.pwnagent.task_variety import class_cap_refusal

        tasks = _cap_tasks({"access_control": 6, "injection": 4})
        assert class_cap_refusal(
            tasks,
            role="pentest-report",
            title="IDOR report of another user",
        ) is None
        assert class_cap_refusal(
            tasks,
            role="api-audit",
            title="Explore /api/orders/99",
            hypothesis="h",
            request="r",
        ) is None

    def test_tasks_of_non_testing_roles_do_not_count(self):
        from pwnproxy.services.pwnagent.task_variety import class_cap_refusal

        # 10 paperwork tasks count zero; 3 access_control tasks are the total.
        tasks = _cap_tasks({"access_control": 3})
        tasks += _cap_tasks({"access_control": 10}, role="pentest-report")
        assert class_cap_refusal(
            tasks, role="api-audit", title="IDOR on /api/orders/99 of another user"
        ) is None
