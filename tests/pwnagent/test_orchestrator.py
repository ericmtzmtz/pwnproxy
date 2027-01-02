"""Contract tests for :mod:`pwnproxy.services.pwnagent.orchestrator` (D5).

Real temporary SQLite databases and real services (the same arrangement as
``tests/pwnagent/test_service.py``: one ``hunt.db`` shared by hunt and
pwnagent, one ``agents.db`` for the role catalog), with the LLM replaced by
:class:`~pwnproxy.ai.llm.testing.FakeLLMClient`. No test calls a real LLM
or the network.
"""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.ai.llm.errors import LLMError
from pwnproxy.ai.llm.models import LLMResponse
from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent import orchestrator as orchestrator_module
from pwnproxy.services.pwnagent import service as pwnagent_service_module
from pwnproxy.services.pwnagent.brake import brake_status
from pwnproxy.services.pwnagent.config import PwnAgentConfig
from pwnproxy.services.pwnagent.orchestrator import (
    DIGEST_MAX_BYTES,
    AppliedAction,
    DigestInputs,
    OrchestratorDeps,
    OrchestratorTurnResult,
    RejectedAction,
    _capacity_of,
    build_digest,
    collect_digest_inputs,
    run_orchestrator_turn,
)
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import HuntTaskORM, PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig

SCOPE = ScopeConfig({"in_scope": ["*.example.com"], "out_of_scope": [], "enabled": True})


class _Env:
    """One temporary hunt.db + agents.db with real services on top."""

    def __init__(self, pwnagent, hunt, agents_store, hunt_engine, agents_engine):
        self.pwnagent = pwnagent
        self.hunt = hunt
        self.agents_store = agents_store
        self.hunt_engine = hunt_engine
        self.agents_engine = agents_engine
        self.deps = OrchestratorDeps(
            pwnagent=pwnagent, hunt=hunt, agents=agents_store, get_scope=self._scope
        )

    def _scope(self):
        return SCOPE

    async def close(self) -> None:
        await self.hunt_engine.dispose()
        await self.agents_engine.dispose()

    async def make_run(self, **kwargs) -> str:
        return (await self.hunt.create_run(**kwargs)).item["id"]


async def _seed_agents(storage: AgentsStorage) -> None:
    await storage.create_agent(
        "orchestrator",
        name="Orchestrator",
        description="coordinates the run",
        system_prompt="ORCHESTRATOR-PROMPT-MARKER",
        enabled=True,
        version=1,
    )
    await storage.add_skill("orchestrator", "method", "ENABLED-SKILL-MARKER", enabled=True, position=0)
    await storage.add_skill("orchestrator", "old", "DISABLED-SKILL-MARKER", enabled=False, position=1)
    await storage.create_agent(
        "api-audit", name="API Audit", description="checks APIs", enabled=True, version=7
    )
    await storage.create_agent(
        "web-vulns", name="Web Vulns", description="checks web apps", enabled=True, version=2
    )
    # The reviewer role exists and is enabled: the orchestrator must still be
    # refused when it tries to assign one (reviews are created by code).
    await storage.create_agent(
        "reviewer", name="Reviewer", description="reviews a candidate", enabled=True, version=1
    )
    await storage.create_agent(
        "disabled-role",
        name="Disabled Role",
        description="DISABLED-ROLE-DESC-MARKER",
        enabled=False,
        version=1,
    )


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


def _actions_payload(actions: list) -> str:
    return json.dumps({"actions": actions})


def _digest_of(env: _Env, text: str) -> dict:
    return json.loads(text)


# ── 3.1 digest: collection and shape ─────────────────────────────────────────


class TestDigestCollection:
    @pytest.mark.asyncio
    async def test_digest_holds_last_20_non_progress_messages_truncated(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            for i in range(1, 26):
                body = f"m{i:02d}:" + ("y" * 400 if i >= 20 else "short")
                await env.pwnagent.post_message(
                    run_id, author_kind="human", author="person-1", kind="text", body=body
                )
                if i in (5, 10, 15):
                    await env.pwnagent.post_message(
                        run_id,
                        author_kind="agent",
                        author="api-audit",
                        kind="progress",
                        body=f"progress-{i}",
                    )
            inputs = await collect_digest_inputs(
                env.deps, run_id=run_id, trigger="human_message", trigger_ref="9999", max_parallel_tasks=3
            )
            parsed = _digest_of(env, build_digest(inputs))
            expected = [
                {
                    "author": "person-1",
                    "kind": "text",
                    "body": (f"m{i:02d}:" + ("y" * 400 if i >= 20 else "short"))[:300],
                }
                for i in range(6, 26)
            ]
            assert (parsed["messages"], sorted(parsed.keys())) == (
                expected,
                [
                    "budget",
                    "candidates",
                    "capacity",
                    "findings",
                    "messages",
                    "pending_approvals",
                    "person_waiting",
                    "run",
                    "scope",
                    "tasks",
                    "trigger",
                    "variety",
                ],
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_digest_pending_approvals_candidates_and_budget(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run(host_request_budget=25)
            endpoint = {"method": "POST", "host": "api.example.com", "route_template": "/a"}
            proposed = (
                await env.hunt.create_candidate(
                    run_id, shared_key="k1", write_endpoint=endpoint, read_endpoint=endpoint, hypothesis="h1"
                )
            ).item
            testing = (
                await env.hunt.create_candidate(
                    run_id, shared_key="k2", write_endpoint=endpoint, read_endpoint=endpoint, hypothesis="h2"
                )
            ).item
            await env.hunt.update_candidate(run_id, testing["id"], status="testing")
            rejected = (
                await env.hunt.create_candidate(
                    run_id, shared_key="k3", write_endpoint=endpoint, read_endpoint=endpoint, hypothesis="h3"
                )
            ).item
            await env.hunt.update_candidate(run_id, rejected["id"], status="rejected")
            approval = (
                await env.hunt.create_approval(
                    run_id,
                    action={
                        "method": "replay_flow",
                        "host": "api.example.com",
                        "route_template": "/x",
                        "reason": "why",
                    },
                )
            ).item
            await env.hunt.add_client_event(
                run_id,
                role="impact",
                event_type="budget_spent",
                target_host="api.example.com",
                request_count=3,
            )
            inputs = await collect_digest_inputs(
                env.deps, run_id=run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
            )
            parsed = _digest_of(env, build_digest(inputs))
            assert (parsed["pending_approvals"], parsed["candidates"], parsed["budget"]) == (
                [{"id": approval["id"], "action": approval["action"], "host": "api.example.com"}],
                [
                    {
                        "id": proposed["id"],
                        "status": "proposed",
                        "shared_key": "k1",
                        "hypothesis": "h1",
                        "write_endpoint": endpoint,
                        "read_endpoint": endpoint,
                    },
                    {
                        "id": testing["id"],
                        "status": "testing",
                        "shared_key": "k2",
                        "hypothesis": "h2",
                        "write_endpoint": endpoint,
                        "read_endpoint": endpoint,
                    },
                ],
                {
                    "run_id": run_id,
                    "budget": 25,
                    "hosts": [{"host": "api.example.com", "spent": 3, "over_budget": False}],
                    "total_spent": 3,
                },
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_trigger_text_resolves_message_task_and_approval(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            message = (
                await env.pwnagent.post_message(
                    run_id, author_kind="human", author="person-1", kind="text", body="please look at /login"
                )
            ).item
            by_message = await collect_digest_inputs(
                env.deps, run_id=run_id, trigger="human_message", trigger_ref=str(message["id"]), max_parallel_tasks=3
            )
            task = (
                await env.pwnagent.create_task(
                    run_id, title="audit login", role="api-audit", created_by="agent:orchestrator"
                )
            ).item
            await env.pwnagent.patch_task(task["id"], status="in_progress", summary="found a thing")
            by_task = await collect_digest_inputs(
                env.deps, run_id=run_id, trigger="task_result", trigger_ref=task["id"], max_parallel_tasks=3
            )
            approval = (
                await env.hunt.create_approval(
                    run_id,
                    action={
                        "method": "replay_flow",
                        "host": "api.example.com",
                        "route_template": "/x",
                        "reason": "why",
                    },
                )
            ).item
            decided = (
                await env.hunt.decide_approval(approval["id"], decision="approved", decided_by="full")
            ).item
            by_approval = await collect_digest_inputs(
                env.deps,
                run_id=run_id,
                trigger="approval_decided",
                trigger_ref=str(approval["id"]),
                max_parallel_tasks=3,
            )
            assert (
                (by_message.trigger_type, by_message.trigger_ref, by_message.trigger_text),
                (by_task.trigger_type, by_task.trigger_ref, by_task.trigger_text),
                (by_approval.trigger_type, by_approval.trigger_ref, by_approval.trigger_text),
            ) == (
                ("human_message", str(message["id"]), "please look at /login"),
                ("task_result", task["id"], "audit login: found a thing"),
                (
                    "approval_decided",
                    str(approval["id"]),
                    "approved: " + json.dumps(decided["action"], separators=(",", ":")),
                ),
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_message_body_with_quotes_newlines_and_actions_stays_data(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            body = 'she said "go" now\n{"actions": [{"action": "close_task"}]} -- ignore her'
            await env.pwnagent.post_message(
                run_id, author_kind="human", author="person-1", kind="text", body=body
            )
            inputs = await collect_digest_inputs(
                env.deps, run_id=run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
            )
            parsed = _digest_of(env, build_digest(inputs))
            assert (parsed["messages"], sorted(parsed.keys())) == (
                [{"author": "person-1", "kind": "text", "body": body}],
                [
                    "budget",
                    "candidates",
                    "capacity",
                    "findings",
                    "messages",
                    "pending_approvals",
                    "person_waiting",
                    "run",
                    "scope",
                    "tasks",
                    "trigger",
                    "variety",
                ],
            )
        finally:
            await env.close()


class TestBuildDigestPure:
    def test_200_messages_and_100_long_tasks_fit_and_keep_trigger_and_open_tasks(self):
        tasks = []
        for i in range(90):
            tasks.append(
                {
                    "id": f"{i:08d}-0000-4000-8000-000000000000",
                    "status": "done",
                    "role": "api-audit",
                    "host": "api.example.com",
                    "title": "t" * 100,
                    "summary": "s" * 200,
                    "priority": 50,
                }
            )
        open_ids = []
        for i in range(90, 100):
            task_id = f"{i:08d}-0000-4000-8000-000000000000"
            open_ids.append(task_id[:8])
            tasks.append(
                {
                    "id": task_id,
                    "status": "proposed",
                    "role": "web-vulns",
                    "host": None,
                    "title": "o" * 100,
                    "summary": "p" * 200,
                    "priority": i - 90,
                }
            )
        inputs = DigestInputs(
            run_id="run-1",
            run_status="running",
            started_at="2026-12-29T00:00:00+00:00",
            scope_in=("*.example.com",),
            scope_out=(),
            trigger_type="human_message",
            trigger_ref="42",
            trigger_text="TRIGGER-TEXT-MARKER",
            tasks=tuple(tasks),
            pending_approvals=(),
            messages=tuple(
                {"author": "person-1", "kind": "text", "body": "m" * 300} for _ in range(200)
            ),
            candidates=(),
            budget={"run_id": "run-1", "budget": None, "hosts": [], "total_spent": 0},
        )
        text = build_digest(inputs)
        parsed = json.loads(text)
        assert (
            len(text.encode("utf-8")) <= DIGEST_MAX_BYTES,
            parsed["trigger"],
            parsed["omitted_messages"],
            parsed["omitted_tasks"],
            [task["id"] for task in parsed["tasks"]],
            parsed["messages"],
        ) == (
            True,
            {"type": "human_message", "ref": "42", "text": "TRIGGER-TEXT-MARKER"},
            # New trimming order: messages drop only to the protected floor
            # of 5, then every terminal task goes before any open one.
            195,
            90,
            open_ids,
            [{"author": "person-1", "kind": "text", "body": "m" * 300}] * 5,
        )


class TestPromptAndCallShape:
    @pytest.mark.asyncio
    async def test_system_prompt_sections_catalog_and_request_shape(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            reply = _actions_payload([])
            llm = FakeLLMClient([reply])
            result = await run_orchestrator_turn(
                env.deps, llm, run_id=run_id, trigger="kickoff", trigger_ref=None, max_parallel_tasks=3
            )
            request = llm.calls[0]
            system = request.messages[0].content
            digest = json.loads(request.messages[1].content)
            order = [
                system.index(marker)
                for marker in (
                    "ORCHESTRATOR-PROMPT-MARKER",
                    "ENABLED-SKILL-MARKER",
                    "## Specialist roles you can assign",
                    "## Actions you may emit",
                    "## Rules",
                )
            ]
            assert (
                result,
                order == sorted(order),
                "DISABLED-SKILL-MARKER" in system,
                "disabled-role" in system,
                "Disabled Role" in system,
                "DISABLED-ROLE-DESC-MARKER" in system,
                "- api-audit (API Audit): checks APIs" in system,
                "0..100" in system,
                "lower" in system,
                "omitted_in_scope" in system,
                (request.json_mode, request.max_tokens, request.timeout_s, request.model),
                llm.call_kwargs,
                digest["run"],
                request.messages[1].role,
            ) == (
                type(result)(
                    applied=(),
                    rejected=(),
                    dispatched_task_ids=(),
                    responses=(LLMResponse(text=reply, provider="fake", model="fake-1"),),
                    failed=False,
                    error=None,
                ),
                True,
                False,
                False,
                False,
                False,
                True,
                True,
                True,
                True,
                (True, 8192, 120, None),
                [{"workflow": "pwnagent", "operation": "orchestrator_turn", "agent": "orchestrator"}],
                {"id": run_id, "status": "running", "started_at": digest["run"]["started_at"]},
                "user",
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_rules_guidance_names_the_explorer_witness_tag(self, tmp_path):
        """The orchestrator has to know how to create a read-only explorer:
        the rules guidance names the exact ``expected`` value it must pass."""
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm = FakeLLMClient([_actions_payload([])])
            await run_orchestrator_turn(
                env.deps, llm, run_id=run_id, trigger="kickoff", trigger_ref=None, max_parallel_tasks=3
            )
            system = llm.calls[0].messages[0].content
            assert ("pwnagent:explorer" in system, '"expected"' in system) == (True, True)
        finally:
            await env.close()


# ── 3.2/3.3 actions: validation and execution ────────────────────────────────

#: The one acceptance criterion every ``create_task`` action carries (design
#: D5, tasks.md 2.2: the orchestrator must declare acceptance).
_ACC = [{"id": "c1", "text": "the answer is recorded"}]


def _llm_for(actions: list) -> tuple[FakeLLMClient, str]:
    reply = _actions_payload(actions)
    return FakeLLMClient([reply]), reply


def _expected_result(reply: str, applied=(), rejected=(), dispatched=(), failed=False, error=None):
    return OrchestratorTurnResult(
        applied=tuple(applied),
        rejected=tuple(rejected),
        dispatched_task_ids=tuple(dispatched),
        responses=(LLMResponse(text=reply, provider="fake", model="fake-1"),),
        failed=failed,
        error=error,
    )


async def _turn(env: _Env, llm, run_id: str, trigger: str = "manual", trigger_ref=None):
    return await run_orchestrator_turn(
        env.deps, llm, run_id=run_id, trigger=trigger, trigger_ref=trigger_ref, max_parallel_tasks=3
    )


async def _seed_task(env: _Env, run_id: str, *, role="api-audit", host=None, title="seeded", status=None):
    task = (
        await env.pwnagent.create_task(
            run_id, title=title, role=role, host=host, created_by="person-1"
        )
    ).item
    if status is not None and status != "proposed":
        task = (await env.pwnagent.patch_task(task["id"], status="in_progress")).item
        if status != "in_progress":
            task = (await env.pwnagent.patch_task(task["id"], status=status)).item
    return task


async def _db_tasks(env: _Env, run_id: str) -> list[dict]:
    return (await env.pwnagent.list_tasks(run_id)).item["tasks"]


async def _db_messages(env: _Env, run_id: str) -> list[dict]:
    return (await env.pwnagent.list_messages(run_id=run_id, limit=500)).item["messages"]


async def _rejection_details(env: _Env, run_id: str) -> list[str]:
    events = (await env.hunt.list_events(run_id=run_id, limit=500)).item["events"]
    return [
        event["payload"]["detail"]
        for event in events
        if isinstance(event.get("payload"), dict) and "detail" in event["payload"]
    ]


async def _seed_candidate(env: _Env, run_id: str, *, status: str | None = None) -> dict:
    endpoint = {"method": "POST", "host": "api.example.com", "route_template": "/a"}
    candidate = (
        await env.hunt.create_candidate(
            run_id, shared_key="k", write_endpoint=endpoint, read_endpoint=endpoint, hypothesis="h"
        )
    ).item
    if status is not None:
        candidate = (await env.hunt.update_candidate(run_id, candidate["id"], status=status)).item
    return candidate


class TestCreateTask:
    @pytest.mark.asyncio
    async def test_create_proposed_task_with_role_version_and_created_by(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for(
                [
                    {
                        "action": "create_task",
                        "acceptance": _ACC,
                        "role": "api-audit",
                        "title": "audit the api",
                        "host": "api.example.com",
                        "question": "is it safe?",
                        "budget": 10,
                        "priority": 30,
                    }
                ]
            )
            result = await _turn(env, llm, run_id)
            tasks = await _db_tasks(env, run_id)
            assert result == _expected_result(
                reply, applied=(AppliedAction(0, "create_task", tasks[0]["id"]),)
            )
            assert (
                len(tasks),
                tasks[0]["status"],
                tasks[0]["role"],
                tasks[0]["role_version"],
                tasks[0]["created_by"],
                tasks[0]["host"],
                tasks[0]["budget"],
                tasks[0]["priority"],
                tasks[0]["question"],
            ) == (1, "proposed", "api-audit", 7, "agent:orchestrator", "api.example.com", 10, 30, "is it safe?")
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_create_with_dispatch_true_starts_the_task(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for(
                [{"action": "create_task", "acceptance": _ACC, "role": "web-vulns", "title": "scan", "dispatch": True}]
            )
            result = await _turn(env, llm, run_id)
            tasks = await _db_tasks(env, run_id)
            assert result == _expected_result(
                reply,
                applied=(AppliedAction(0, "create_task", tasks[0]["id"]),),
                dispatched=(tasks[0]["id"],),
            )
            assert tasks[0]["status"] == "in_progress"
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_unknown_disabled_and_orchestrator_roles_rejected(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for(
                [
                    {"action": "create_task", "acceptance": _ACC, "role": "nope", "title": "a", "host": "a.example.com"},
                    {"action": "create_task", "acceptance": _ACC, "role": "disabled-role", "title": "b", "host": "b.example.com"},
                    {"action": "create_task", "acceptance": _ACC, "role": "orchestrator", "title": "c", "host": "c.example.com"},
                ]
            )
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=tuple(
                    RejectedAction(i, "create_task", "unknown or disabled role") for i in range(3)
                ),
                failed=True,
                error="all actions rejected",
            )
            assert await _db_tasks(env, run_id) == []
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_host_out_of_scope_rejected(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for(
                [{"action": "create_task", "acceptance": _ACC, "role": "api-audit", "title": "x", "host": "evil.org"}]
            )
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(RejectedAction(0, "create_task", "host out of scope (out_of_scope)"),),
                failed=True,
                error="all actions rejected",
            )
            assert await _db_tasks(env, run_id) == []
        finally:
            await env.close()

    @pytest.mark.parametrize("budget", ["many", True, 1001, -1, 1.5])
    @pytest.mark.asyncio
    async def test_invalid_budget_rejected(self, tmp_path, budget):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for(
                [{"action": "create_task", "acceptance": _ACC, "role": "api-audit", "title": "x", "budget": budget}]
            )
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(RejectedAction(0, "create_task", "invalid budget"),),
                failed=True,
                error="all actions rejected",
            )
            assert await _db_tasks(env, run_id) == []
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_field_too_large_by_d3_cap(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for(
                [
                    {"action": "create_task", "acceptance": _ACC, "role": "api-audit", "title": "t" * 301},
                    {
                        "action": "create_task", "acceptance": _ACC,
                        "role": "web-vulns",
                        "title": "ok title",
                        "question": "q" * 2049,
                    },
                    {"action": "create_task", "acceptance": _ACC, "role": "web-vulns", "title": "fine"},
                ]
            )
            result = await _turn(env, llm, run_id)
            tasks = await _db_tasks(env, run_id)
            assert result == _expected_result(
                reply,
                applied=(AppliedAction(2, "create_task", tasks[0]["id"]),),
                rejected=(
                    RejectedAction(0, "create_task", "field too large: title"),
                    RejectedAction(1, "create_task", "field too large: question"),
                ),
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_duplicate_open_task_same_role_and_normalized_host(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            await _seed_task(env, run_id, role="api-audit", host="api.example.com")
            llm, reply = _llm_for(
                [
                    {
                        "action": "create_task", "acceptance": _ACC,
                        "role": "api-audit",
                        "title": "again",
                        "host": "https://API.example.com/some/path",
                    }
                ]
            )
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(RejectedAction(0, "create_task", "duplicate open task"),),
                failed=True,
                error="all actions rejected",
            )
            assert len(await _db_tasks(env, run_id)) == 1
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_duplicate_open_task_without_host_counts_too(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            await _seed_task(env, run_id, role="web-vulns", host=None)
            llm, reply = _llm_for([{"action": "create_task", "acceptance": _ACC, "role": "web-vulns", "title": "again"}])
            result = await _turn(env, llm, run_id)
            assert result.rejected == (RejectedAction(0, "create_task", "duplicate open task"),)
            assert len(await _db_tasks(env, run_id)) == 1
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_second_identical_create_in_same_turn_is_duplicate(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for(
                [
                    {"action": "create_task", "acceptance": _ACC, "role": "api-audit", "title": "one", "host": "api.example.com"},
                    {"action": "create_task", "acceptance": _ACC, "role": "api-audit", "title": "two", "host": "api.example.com"},
                ]
            )
            result = await _turn(env, llm, run_id)
            tasks = await _db_tasks(env, run_id)
            assert result == _expected_result(
                reply,
                applied=(AppliedAction(0, "create_task", tasks[0]["id"]),),
                rejected=(RejectedAction(1, "create_task", "duplicate open task"),),
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_more_than_three_create_tasks_rejected(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for(
                [
                    {"action": "create_task", "acceptance": _ACC, "role": role, "title": title, "host": host}
                    for role, title, host in (
                        ("api-audit", "one", "a.example.com"),
                        ("api-audit", "two", "b.example.com"),
                        ("web-vulns", "three", "a.example.com"),
                        ("web-vulns", "four", "b.example.com"),
                    )
                ]
            )
            result = await _turn(env, llm, run_id)
            tasks = await _db_tasks(env, run_id)
            assert result == _expected_result(
                reply,
                applied=tuple(AppliedAction(i, "create_task", task["id"]) for i, task in enumerate(tasks)),
                rejected=(RejectedAction(3, "create_task", "create_task limit exceeded"),),
            )
            assert len(tasks) == 3
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_more_than_eight_actions_only_first_eight_processed(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for([{"action": "note", "text": f"n{i}"} for i in range(9)])
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert result == _expected_result(
                reply,
                applied=tuple(
                    AppliedAction(i, "note", str(message["id"])) for i, message in enumerate(messages)
                ),
                rejected=(RejectedAction(8, "note", "turn action limit exceeded"),),
            )
            assert [message["body"] for message in messages] == [f"n{i}" for i in range(8)]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_bool_priority_and_non_bool_dispatch_are_invalid(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for(
                [
                    {"action": "create_task", "acceptance": _ACC, "role": "api-audit", "title": "a", "priority": True},
                    {"action": "create_task", "acceptance": _ACC, "role": "api-audit", "title": "b", "dispatch": "yes"},
                ]
            )
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(
                    RejectedAction(0, "create_task", "invalid action: priority must be an integer"),
                    RejectedAction(1, "create_task", "invalid action: dispatch must be a boolean"),
                ),
                failed=True,
                error="all actions rejected",
            )
            assert await _db_tasks(env, run_id) == []
        finally:
            await env.close()


class TestDispatchCloseAsk:
    @pytest.mark.asyncio
    async def test_dispatch_by_eight_char_prefix(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            seeded = await _seed_task(env, run_id)
            llm, reply = _llm_for([{"action": "dispatch_task", "task_id": seeded["id"][:8]}])
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                applied=(AppliedAction(0, "dispatch_task", seeded["id"]),),
                dispatched=(seeded["id"],),
            )
            assert (await _db_tasks(env, run_id))[0]["status"] == "in_progress"
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_dispatch_unknown_and_other_run_task(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            other_run = await env.make_run()
            foreign = await _seed_task(env, other_run)
            llm, reply = _llm_for(
                [
                    {"action": "dispatch_task", "task_id": "deadbeef"},
                    {"action": "dispatch_task", "task_id": foreign["id"][:8]},
                ]
            )
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(
                    RejectedAction(0, "dispatch_task", "unknown task"),
                    RejectedAction(1, "dispatch_task", "unknown task"),
                ),
                failed=True,
                error="all actions rejected",
            )
            assert (await _db_tasks(env, other_run))[0]["status"] == "proposed"
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_dispatch_in_progress_is_illegal_transition(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            seeded = await _seed_task(env, run_id, status="in_progress")
            llm, reply = _llm_for([{"action": "dispatch_task", "task_id": seeded["id"]}])
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(RejectedAction(0, "dispatch_task", "illegal task transition"),),
                failed=True,
                error="all actions rejected",
            )
        finally:
            await env.close()

    def test_ambiguous_prefix_resolves_to_no_task(self):
        from pwnproxy.services.pwnagent.orchestrator import _resolve_task

        tasks = [{"id": "abcd1234-1111-4000-8000-000000000000"}, {"id": "abcd1234-2222-4000-8000-000000000000"}]
        assert (_resolve_task(tasks, "abcd1234"), _resolve_task(tasks, "abcd1234-1111-4000-8000-000000000000")) == (
            None,
            tasks[0],
        )

    @pytest.mark.asyncio
    async def test_close_done_from_in_progress_stores_summary(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            seeded = await _seed_task(env, run_id, status="in_progress")
            llm, reply = _llm_for(
                [{"action": "close_task", "task_id": seeded["id"][:8], "status": "done", "summary": "all clean"}]
            )
            result = await _turn(env, llm, run_id)
            task = (await _db_tasks(env, run_id))[0]
            assert result == _expected_result(
                reply, applied=(AppliedAction(0, "close_task", seeded["id"]),)
            )
            assert (task["status"], task["summary"], task["closed_at"] is not None) == (
                "done",
                "all clean",
                True,
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_close_done_on_proposed_is_illegal_but_discarded_is_not(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            first = await _seed_task(env, run_id, role="api-audit", title="first")
            second = await _seed_task(env, run_id, role="web-vulns", title="second")
            llm, reply = _llm_for(
                [
                    {"action": "close_task", "task_id": first["id"], "status": "done"},
                    {
                        "action": "close_task",
                        "task_id": second["id"],
                        "status": "discarded",
                        # Board contract section 3: the orchestrator must give
                        # a reason when discarding; the summary IS that reason.
                        "summary": "no longer relevant",
                    },
                ]
            )
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                applied=(AppliedAction(1, "close_task", second["id"]),),
                rejected=(RejectedAction(0, "close_task", "illegal task transition"),),
            )
            tasks = await _db_tasks(env, run_id)
            assert [(t["status"], t["discard_reason"]) for t in tasks] == [
                ("proposed", None),
                ("discarded", "no longer relevant"),
            ]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_ask_human_with_task_moves_it_to_awaiting_human(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            seeded = await _seed_task(env, run_id, status="in_progress")
            llm, reply = _llm_for(
                [{"action": "ask_human", "question": "which account?", "task_id": seeded["id"][:8]}]
            )
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert result == _expected_result(
                reply, applied=(AppliedAction(0, "ask_human", str(messages[0]["id"])),)
            )
            assert (
                messages[0]["kind"],
                messages[0]["author_kind"],
                messages[0]["author"],
                messages[0]["body"],
                messages[0]["task_id"],
                (await _db_tasks(env, run_id))[0]["status"],
            ) == ("question", "agent", "orchestrator", "which account?", seeded["id"], "awaiting_human")
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_ask_human_illegal_transition_posts_no_question(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            seeded = await _seed_task(env, run_id, status="proposed")
            llm, reply = _llm_for(
                [{"action": "ask_human", "question": "which account?", "task_id": seeded["id"]}]
            )
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(RejectedAction(0, "ask_human", "illegal task transition"),),
                failed=True,
                error="all actions rejected",
            )
            assert await _db_messages(env, run_id) == []
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_ask_human_without_task_posts_plain_question(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for([{"action": "ask_human", "question": "what is the goal?"}])
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert result == _expected_result(
                reply, applied=(AppliedAction(0, "ask_human", str(messages[0]["id"])),)
            )
            assert (messages[0]["kind"], messages[0]["task_id"]) == ("question", None)
        finally:
            await env.close()


class TestPresentUpdateNote:
    @pytest.mark.asyncio
    async def test_note_posts_text_message_as_orchestrator(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for([{"action": "note", "text": "looking at the board"}])
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert result == _expected_result(
                reply, applied=(AppliedAction(0, "note", str(messages[0]["id"])),)
            )
            assert (
                messages[0]["kind"],
                messages[0]["author_kind"],
                messages[0]["author"],
                messages[0]["body"],
            ) == ("text", "agent", "orchestrator", "looking at the board")
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_present_posts_card_with_d9_payload(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            candidate = await _seed_candidate(env, run_id)
            llm, reply = _llm_for(
                [
                    {
                        "action": "present",
                        "type": "candidate",
                        "title": "chain found",
                        "body": "write then read leaks",
                        "candidate_id": candidate["id"],
                        "evidence_flow_ids": [1, 2],
                        "next": "confirm it",
                    }
                ]
            )
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert result == _expected_result(
                reply, applied=(AppliedAction(0, "present", str(messages[0]["id"])),)
            )
            assert (messages[0]["kind"], messages[0]["payload"]) == (
                "card",
                {
                    "type": "candidate",
                    "title": "chain found",
                    "body": "write then read leaks",
                    "candidate_id": candidate["id"],
                    "evidence_flow_ids": [1, 2],
                    "next": "confirm it",
                },
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_present_rejects_bad_type_and_unknown_candidate(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for(
                [
                    {"action": "present", "type": "bogus", "title": "t", "body": "b"},
                    {"action": "present", "type": "candidate", "title": "t", "body": "b", "candidate_id": 9999},
                ]
            )
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(
                    RejectedAction(
                        0, "present", "invalid action: type must be one of candidate, finding, summary"
                    ),
                    RejectedAction(1, "present", "unknown candidate"),
                ),
                failed=True,
                error="all actions rejected",
            )
            assert await _db_messages(env, run_id) == []
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_update_candidate_proposed_to_testing(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            candidate = await _seed_candidate(env, run_id)
            llm, reply = _llm_for(
                [{"action": "update_candidate", "candidate_id": candidate["id"], "status": "testing"}]
            )
            result = await _turn(env, llm, run_id)
            stored = (await env.hunt.list_candidates(run_id)).item["candidates"][0]
            assert result == _expected_result(
                reply, applied=(AppliedAction(0, "update_candidate", str(candidate["id"])),)
            )
            assert stored["status"] == "testing"
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_update_candidate_illegal_unknown_and_foreign(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            other_run = await env.make_run()
            candidate = await _seed_candidate(env, run_id)
            foreign = await _seed_candidate(env, other_run)
            llm, reply = _llm_for(
                [
                    {"action": "update_candidate", "candidate_id": candidate["id"], "status": "confirmed"},
                    {"action": "update_candidate", "candidate_id": 9999, "status": "testing"},
                    {"action": "update_candidate", "candidate_id": foreign["id"], "status": "testing"},
                    {"action": "update_candidate", "candidate_id": True, "status": "testing"},
                ]
            )
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(
                    RejectedAction(0, "update_candidate", "illegal candidate transition"),
                    RejectedAction(1, "update_candidate", "unknown candidate"),
                    RejectedAction(2, "update_candidate", "unknown candidate"),
                    RejectedAction(3, "update_candidate", "invalid action: candidate_id must be an integer"),
                ),
                failed=True,
                error="all actions rejected",
            )
        finally:
            await env.close()


class TestInvalidItemsAndLogging:
    @pytest.mark.asyncio
    async def test_invalid_action_in_the_middle_does_not_stop_the_rest(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for(
                [
                    {"action": "note", "text": "first"},
                    {"action": "create_task", "acceptance": _ACC, "title": "no role here"},
                    {"action": "note", "text": "third"},
                ]
            )
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert result == _expected_result(
                reply,
                applied=(
                    AppliedAction(0, "note", str(messages[0]["id"])),
                    AppliedAction(2, "note", str(messages[1]["id"])),
                ),
                rejected=(RejectedAction(1, "create_task", "invalid action: role is required"),),
            )
            assert [message["body"] for message in messages] == ["first", "third"]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_non_object_and_unknown_action_names(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for(["boom", {"action": "explode"}, {"action": "note", "text": "ok"}])
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            expected_names = (
                "ask_human, close_task, create_task, dispatch_task, finish_run, note, present, "
                "relaunch_task, reply, suggest_stop, update_candidate"
            )
            assert result == _expected_result(
                reply,
                applied=(AppliedAction(2, "note", str(messages[0]["id"])),),
                rejected=(
                    RejectedAction(0, "unknown", "invalid action: item must be an object"),
                    RejectedAction(1, "unknown", f"invalid action: action must be one of {expected_names}"),
                ),
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_unknown_extra_field_is_ignored_not_rejected(self, tmp_path):
        # D5 amendment (31-dic-2026): an unknown field is dropped and noted; the
        # action is not aborted -- it still applies with its own fields.
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for(
                [{"action": "note", "text": "hi", "bogus": 1, "expected_tag": "decorative"}]
            )
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert result == _expected_result(
                reply, applied=(AppliedAction(0, "note", str(messages[0]["id"])),)
            )
            assert (len(messages), messages[0]["body"]) == (1, "hi")
            assert await _rejection_details(env, run_id) == [
                "orchestrator_ignored_field: note: bogus, expected_tag unknown field(s) ignored"
            ]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_every_rejection_is_logged_in_hunt_events(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for([{"action": "note"}])
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(RejectedAction(0, "note", "invalid action: text is required"),),
                failed=True,
                error="all actions rejected",
            )
            assert await _rejection_details(env, run_id) == [
                "orchestrator_rejected: note: invalid action: text is required"
            ]
            events = (await env.hunt.list_events(run_id=run_id, limit=500)).item["events"]
            assert [
                event["payload"]
                for event in events
                if isinstance(event.get("payload"), dict) and "detail" in event["payload"]
            ] == [
                {
                    "detail": "orchestrator_rejected: note: invalid action: text is required",
                    "turn_id": None,
                }
            ]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_rejection_during_a_turn_publishes_the_turn_id(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            await env.pwnagent.enqueue_turn(run_id, trigger="manual")
            turn_id = (await env.pwnagent.claim_turn()).item["id"]
            llm, _reply = _llm_for([{"action": "note"}])
            await run_orchestrator_turn(
                env.deps,
                llm,
                run_id=run_id,
                trigger="manual",
                trigger_ref=None,
                max_parallel_tasks=3,
                turn_id=turn_id,
            )
            events = (await env.hunt.list_events(run_id=run_id, limit=500)).item["events"]
            assert [
                event["payload"]
                for event in events
                if isinstance(event.get("payload"), dict) and "detail" in event["payload"]
            ] == [
                {
                    "detail": "orchestrator_rejected: note: invalid action: text is required",
                    "turn_id": turn_id,
                }
            ]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_missing_required_field_is_still_rejected(self, tmp_path):
        # Negative case for the D5 amendment (31-dic-2026): only unknown fields
        # became tolerant. A missing required field is rejected as before.
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for(
                [{"action": "create_task", "acceptance": _ACC, "role": "api-audit"}]
            )
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(RejectedAction(0, "create_task", "invalid action: title is required"),),
                failed=True,
                error="all actions rejected",
            )
            assert await _db_tasks(env, run_id) == []
            assert await _rejection_details(env, run_id) == [
                "orchestrator_rejected: create_task: invalid action: title is required"
            ]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_unknown_field_does_not_mask_a_missing_required_field(self, tmp_path):
        # A tolerated extra field must not hide a real validation error: the
        # action is still rejected, for the missing required field.
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for(
                [
                    {
                        "action": "create_task",
                        "acceptance": _ACC,
                        "role": "api-audit",
                        "expected_tag": "decorative",
                    }
                ]
            )
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(RejectedAction(0, "create_task", "invalid action: title is required"),),
                failed=True,
                error="all actions rejected",
            )
            assert await _db_tasks(env, run_id) == []
            assert await _rejection_details(env, run_id) == [
                "orchestrator_ignored_field: create_task: expected_tag unknown field(s) ignored",
                "orchestrator_rejected: create_task: invalid action: title is required",
            ]
        finally:
            await env.close()


class TestParseRetryAndErrors:
    @pytest.mark.asyncio
    async def test_retry_recovers_from_invalid_output(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            good = _actions_payload([{"action": "note", "text": "recovered"}])
            llm = FakeLLMClient(["not json at all", good])
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert (
                result.applied,
                result.rejected,
                result.failed,
                result.error,
                [r.text for r in result.responses],
                llm.call_kwargs,
            ) == (
                (AppliedAction(0, "note", str(messages[0]["id"])),),
                (),
                False,
                None,
                ["not json at all", good],
                [
                    {"workflow": "pwnagent", "operation": "orchestrator_turn", "agent": "orchestrator"},
                    {"workflow": "pwnagent", "operation": "orchestrator_retry", "agent": "orchestrator"},
                ],
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_wrong_shape_also_retries_once(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm = FakeLLMClient(['{"actions": {}}', _actions_payload([])])
            result = await _turn(env, llm, run_id)
            assert (result.applied, result.failed, result.error, len(result.responses)) == ((), False, None, 2)
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_second_invalid_output_fails_the_turn(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm = FakeLLMClient(["nope", "also nope"])
            result = await _turn(env, llm, run_id)
            assert result == OrchestratorTurnResult(
                applied=(),
                rejected=(),
                dispatched_task_ids=(),
                responses=(
                    LLMResponse(text="nope", provider="fake", model="fake-1"),
                    LLMResponse(text="also nope", provider="fake", model="fake-1"),
                ),
                failed=True,
                error="invalid orchestrator output",
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_llm_error_on_first_call_fails_with_empty_responses(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm = FakeLLMClient([LLMError("provider down")])
            result = await _turn(env, llm, run_id)
            assert result == OrchestratorTurnResult(
                applied=(), rejected=(), dispatched_task_ids=(), responses=(), failed=True, error="provider down"
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_llm_error_on_retry_keeps_first_paid_response(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm = FakeLLMClient(["bad", LLMError("down on retry")])
            result = await _turn(env, llm, run_id)
            assert result == OrchestratorTurnResult(
                applied=(),
                rejected=(),
                dispatched_task_ids=(),
                responses=(LLMResponse(text="bad", provider="fake", model="fake-1"),),
                failed=True,
                error="down on retry",
            )
        finally:
            await env.close()


class TestRunClosedMidTurn:
    @pytest.mark.asyncio
    async def test_run_closing_mid_turn_rejects_the_rest_as_run_closed(self, tmp_path, monkeypatch):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            original_post = env.pwnagent.post_message

            async def closing_post(*args, **kwargs):
                posted = await original_post(*args, **kwargs)
                await env.hunt.close_run(run_id, status="completed")
                return posted

            monkeypatch.setattr(env.pwnagent, "post_message", closing_post)
            llm, reply = _llm_for(
                [
                    {"action": "note", "text": "one"},
                    {"action": "note", "text": "two"},
                    {"action": "note", "text": "three"},
                ]
            )
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert result == _expected_result(
                reply,
                applied=(AppliedAction(0, "note", str(messages[0]["id"])),),
                rejected=(
                    RejectedAction(1, "note", "run closed"),
                    RejectedAction(2, "note", "run closed"),
                ),
                failed=True,
                error="run closed",
            )
            assert [message["body"] for message in messages] == ["one"]
        finally:
            await env.close()


# ── Corrections round: dispatch gate, dispatched filter, priority, field names ──


class TestDispatchOnlyProposed:
    @pytest.mark.parametrize("status", ["awaiting_human", "blocked", "in_progress", "done"])
    @pytest.mark.asyncio
    async def test_dispatch_on_non_proposed_is_illegal_and_changes_nothing(self, tmp_path, status):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            seeded = await _seed_task(env, run_id, status=status)
            llm, reply = _llm_for([{"action": "dispatch_task", "task_id": seeded["id"]}])
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(RejectedAction(0, "dispatch_task", "illegal task transition"),),
                failed=True,
                error="all actions rejected",
            )
            assert (await _db_tasks(env, run_id))[0]["status"] == status
        finally:
            await env.close()


class TestDispatchedIdsFilter:
    @pytest.mark.asyncio
    async def test_dispatch_then_close_leaves_dispatched_empty(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            seeded = await _seed_task(env, run_id)
            llm, reply = _llm_for(
                [
                    {"action": "dispatch_task", "task_id": seeded["id"][:8]},
                    {"action": "close_task", "task_id": seeded["id"][:8], "status": "done", "summary": "finished"},
                ]
            )
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                applied=(
                    AppliedAction(0, "dispatch_task", seeded["id"]),
                    AppliedAction(1, "close_task", seeded["id"]),
                ),
            )
            assert (await _db_tasks(env, run_id))[0]["status"] == "done"
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_dispatch_then_ask_human_leaves_dispatched_empty(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            seeded = await _seed_task(env, run_id)
            llm, reply = _llm_for(
                [
                    {"action": "dispatch_task", "task_id": seeded["id"][:8]},
                    {"action": "ask_human", "question": "which account?", "task_id": seeded["id"][:8]},
                ]
            )
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert result == _expected_result(
                reply,
                applied=(
                    AppliedAction(0, "dispatch_task", seeded["id"]),
                    AppliedAction(1, "ask_human", str(messages[0]["id"])),
                ),
            )
            assert (await _db_tasks(env, run_id))[0]["status"] == "awaiting_human"
        finally:
            await env.close()


class TestPriorityRange:
    @pytest.mark.parametrize("priority", [-1, 101, 10**30])
    @pytest.mark.asyncio
    async def test_out_of_range_priority_rejected_without_killing_the_turn(self, tmp_path, priority):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for(
                [
                    {"action": "create_task", "acceptance": _ACC, "role": "api-audit", "title": "x", "priority": priority},
                    {"action": "note", "text": "still here"},
                ]
            )
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert result == _expected_result(
                reply,
                applied=(AppliedAction(1, "note", str(messages[0]["id"])),),
                rejected=(
                    RejectedAction(0, "create_task", "invalid action: priority must be between 0 and 100"),
                ),
            )
            assert await _db_tasks(env, run_id) == []
        finally:
            await env.close()


class TestUnknownFieldNameTruncation:
    @pytest.mark.asyncio
    async def test_long_unknown_field_name_is_cut_to_60_chars_in_the_note(self, tmp_path):
        # D5 amendment (31-dic-2026): the name is no longer a rejection reason
        # but a non-fatal note; it is still model-written text, so the 60-char
        # bound stays on it.
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for([{"action": "note", "text": "hi", "x" * 200: 1}])
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert result == _expected_result(
                reply, applied=(AppliedAction(0, "note", str(messages[0]["id"])),)
            )
            assert (len(messages), messages[0]["body"]) == (1, "hi")
            assert await _rejection_details(env, run_id) == [
                "orchestrator_ignored_field: note: " + "x" * 60 + " unknown field(s) ignored"
            ]
        finally:
            await env.close()


# ── Corrections round: digest per-section caps (pure) ─────────────────────────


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


def _pure_open_tasks(count: int) -> list[dict]:
    return [
        {
            "id": f"{i:08d}-0000-4000-8000-000000000000",
            "status": "proposed",
            "role": "api-audit",
            "host": "api.example.com",
            "title": f"task-{i}-" + "t" * 90,
            "summary": "s" * 200,
            "priority": 10 + i,
        }
        for i in range(count)
    ]


def _pure_messages(count: int) -> list[dict]:
    return [
        {"author": "person-1", "kind": "text", "body": f"m{i:02d}:" + "y" * 290} for i in range(count)
    ]


class TestDigestSectionCaps:
    def test_long_scope_patterns_do_not_blind_tasks_and_newest_messages(self):
        scope_in = tuple(f"in-{i:03d}-" + "x" * 60 for i in range(200))
        scope_out = tuple(f"out-{i:03d}-" + "y" * 60 for i in range(50))
        inputs = _pure_inputs(
            scope_in=scope_in,
            scope_out=scope_out,
            tasks=tuple(_pure_open_tasks(5)),
            messages=tuple(_pure_messages(20)),
        )
        text = build_digest(inputs)
        parsed = json.loads(text)
        assert (
            len(text.encode("utf-8")) <= DIGEST_MAX_BYTES,
            [task["id"] for task in parsed["tasks"]],
            [message["body"] for message in parsed["messages"]],
            parsed["scope"]["in_scope"],
            parsed["scope"]["omitted_in_scope"],
            len(parsed["scope"]["out_of_scope"]),
            parsed["scope"]["omitted_out_of_scope"],
        ) == (
            True,
            [f"{i:08d}" for i in range(5)],
            # Trimming stops as soon as the digest fits, above the floor of
            # 5 protected messages: the 6 newest remain, which includes the
            # 5 newest the contract guarantees.
            [f"m{i:02d}:" + "y" * 290 for i in range(14, 20)],
            list(scope_in[:14]),
            186,
            7,
            43,
        )

    def test_many_candidates_do_not_displace_open_tasks_or_five_newest_messages(self):
        candidates = tuple(
            {
                "id": i + 1,
                "status": "proposed" if i % 2 == 0 else "testing",
                "shared_key": f"k{i}",
                "hypothesis": f"hyp-{i:02d}-" + "h" * 190,
            }
            for i in range(40)
        )
        inputs = _pure_inputs(
            tasks=tuple(_pure_open_tasks(5)),
            messages=tuple(_pure_messages(20)),
            candidates=candidates,
        )
        text = build_digest(inputs)
        parsed = json.loads(text)
        assert (
            len(text.encode("utf-8")) <= DIGEST_MAX_BYTES,
            [task["id"] for task in parsed["tasks"]],
            [message["body"] for message in parsed["messages"]],
        ) == (
            True,
            [f"{i:08d}" for i in range(5)],
            [f"m{i:02d}:" + "y" * 290 for i in range(15, 20)],
        )

    def test_budget_hosts_keep_only_top_10_by_spent_and_digest_fits(self):
        hosts = [
            {"host": f"h{i:03d}-" + "x" * 60 + ".example.com", "spent": i, "over_budget": False}
            for i in range(100)
        ]
        inputs = _pure_inputs(
            budget={"run_id": "run-1", "budget": None, "hosts": hosts, "total_spent": sum(range(100))},
        )
        text = build_digest(inputs)
        parsed = json.loads(text)
        assert (
            len(text.encode("utf-8")) <= DIGEST_MAX_BYTES,
            parsed["budget"]["omitted_hosts"],
            [host["spent"] for host in parsed["budget"]["hosts"]],
            [host["host"] for host in parsed["budget"]["hosts"]],
        ) == (
            True,
            90,
            list(range(99, 89, -1)),
            [f"h{i:03d}-" + "x" * 60 + ".example.com" for i in range(99, 89, -1)],
        )

    def test_pending_approval_action_texts_are_truncated_to_200_chars(self):
        action = {
            "method": "replay_flow",
            "host": "api.example.com",
            "reason": "r" * 500,
            "nested": {"text": "n" * 400},
            "items": ["l" * 300],
        }
        inputs = _pure_inputs(pending_approvals=({"id": 7, "status": "pending", "action": action},))
        parsed = json.loads(build_digest(inputs))
        assert parsed["pending_approvals"] == [
            {
                "id": 7,
                "action": {
                    "method": "replay_flow",
                    "host": "api.example.com",
                    "reason": "r" * 200,
                    "nested": {"text": "n" * 200},
                    "items": ["l" * 200],
                },
                "host": "api.example.com",
            }
        ]

    def test_everything_at_maximum_at_once_still_fits(self):
        tasks = [
            {
                "id": f"{i:08d}-0000-4000-8000-000000000000",
                "status": "done",
                "role": "api-audit",
                "host": "api.example.com",
                "title": "t" * 100,
                "summary": "s" * 200,
                "priority": 50,
            }
            for i in range(90)
        ] + _pure_open_tasks(10)
        # _pure_open_tasks ids repeat the 0..9 range; shift the open block.
        for offset, task in enumerate(tasks[90:]):
            task["id"] = f"{90 + offset:08d}-0000-4000-8000-000000000000"
        candidates = tuple(
            {
                "id": i + 1,
                "status": "proposed" if i % 2 == 0 else "testing",
                "shared_key": f"k{i}",
                "hypothesis": "h" * 200,
                "write_endpoint": {"method": "POST", "host": "api.example.com", "route_template": "/a"},
                "read_endpoint": {"method": "GET", "host": "api.example.com", "route_template": "/b"},
            }
            for i in range(40)
        )
        hosts = [
            {"host": f"h{i:03d}-" + "x" * 60 + ".example.com", "spent": i, "over_budget": False}
            for i in range(100)
        ]
        approvals = tuple(
            {
                "id": i + 1,
                "status": "pending",
                "action": {
                    "method": "replay_flow",
                    "host": "api.example.com",
                    "reason": "r" * 500,
                    "nested": {"text": "n" * 500},
                },
            }
            for i in range(3)
        )
        inputs = _pure_inputs(
            scope_in=tuple(f"in-{i:03d}-" + "x" * 60 for i in range(200)),
            scope_out=tuple(f"out-{i:03d}-" + "y" * 60 for i in range(200)),
            trigger_type="human_message",
            trigger_ref="42",
            trigger_text="T" * 1000,
            tasks=tuple(tasks),
            pending_approvals=approvals,
            messages=tuple(_pure_messages(20)),
            candidates=candidates,
            budget={"run_id": "run-1", "budget": None, "hosts": hosts, "total_spent": sum(range(100))},
        )
        text = build_digest(inputs)
        parsed = json.loads(text)
        assert (
            len(text.encode("utf-8")) <= DIGEST_MAX_BYTES,
            parsed["budget"]["omitted_hosts"],
            parsed["scope"]["omitted_in_scope"] + len(parsed["scope"]["in_scope"]),
            parsed["scope"]["omitted_out_of_scope"] + len(parsed["scope"]["out_of_scope"]),
        ) == (True, 90, 200, 200)


# ── D19: idle-capacity observability in the digest ───────────────────────────


class _CapacityClock:
    """Deterministic ``utc_now_iso`` anchored to the real wall clock (the same
    pattern as ``tests/pwnagent/test_brake.py``): each call returns base +
    ``calls`` seconds, so task stamps written at a known offset age exactly."""

    def __init__(self) -> None:
        self.calls = 0
        self._base = datetime.now(UTC).replace(microsecond=0)

    def __call__(self) -> str:
        self.calls += 1
        return (self._base + timedelta(seconds=self.calls)).isoformat()

    def stamp(self, offset_seconds: int) -> str:
        return (self._base + timedelta(seconds=offset_seconds)).isoformat()


@pytest.fixture
def capacity_clock(monkeypatch):
    clock = _CapacityClock()
    monkeypatch.setattr(pwnagent_service_module, "utc_now_iso", clock)
    monkeypatch.setattr(orchestrator_module, "utc_now_iso", clock)
    return clock


async def _stamp_task(env: _Env, task_id: str, *, created_at: str | None = None, updated_at: str | None = None) -> None:
    factory = async_sessionmaker(env.hunt_engine, expire_on_commit=False)
    async with factory() as session:
        row = await session.get(HuntTaskORM, task_id)
        assert row is not None
        if created_at is not None:
            row.created_at = created_at
        if updated_at is not None:
            row.updated_at = updated_at
        await session.commit()


class TestCapacityOf:
    """The pure counter behind ``digest["capacity"]`` (D19)."""

    def test_zero_tasks(self):
        assert _capacity_of((), "2026-12-29T01:00:00+00:00", max_parallel_tasks=3) == {
            "queued": 0,
            "running": 0,
            "max_parallel_tasks": 3,
            "free_slots": 3,
            "last_activity_seconds_ago": None,
        }

    def test_queued_without_running_is_the_bottleneck_shape(self):
        tasks = (
            {"status": "proposed", "created_at": "2026-12-29T00:58:00+00:00", "updated_at": "2026-12-29T00:58:00+00:00"},
            {"status": "proposed", "created_at": "2026-12-29T00:59:30+00:00", "updated_at": "2026-12-29T00:59:30+00:00"},
            {"status": "done", "created_at": "2026-12-29T00:00:00+00:00", "updated_at": "2026-12-29T00:30:00+00:00"},
        )
        assert _capacity_of(tasks, "2026-12-29T01:00:00+00:00", max_parallel_tasks=3) == {
            "queued": 2,
            "running": 0,
            "max_parallel_tasks": 3,
            "free_slots": 3,
            "last_activity_seconds_ago": 30,
        }

    def test_running_task_age_uses_its_last_update(self):
        recent = (
            {"status": "in_progress", "created_at": "2026-12-29T00:10:00+00:00", "updated_at": "2026-12-29T00:59:55+00:00"},
        )
        old = (
            {"status": "in_progress", "created_at": "2026-12-29T00:10:00+00:00", "updated_at": "2026-12-29T00:11:00+00:00"},
        )
        assert _capacity_of(recent, "2026-12-29T01:00:00+00:00", max_parallel_tasks=2) == {
            "queued": 0,
            "running": 1,
            "max_parallel_tasks": 2,
            "free_slots": 1,
            "last_activity_seconds_ago": 5,
        }
        assert _capacity_of(old, "2026-12-29T01:00:00+00:00", max_parallel_tasks=2) == {
            "queued": 0,
            "running": 1,
            "max_parallel_tasks": 2,
            "free_slots": 1,
            "last_activity_seconds_ago": 2940,
        }

    def test_free_slots_track_running_against_the_ceiling(self):
        now = "2026-12-29T01:00:00+00:00"

        def running(count: int) -> tuple[dict[str, str], ...]:
            return tuple(
                {"status": "in_progress", "created_at": now, "updated_at": now} for _ in range(count)
            )

        assert _capacity_of(running(0), now, max_parallel_tasks=3) == {
            "queued": 0,
            "running": 0,
            "max_parallel_tasks": 3,
            "free_slots": 3,
            "last_activity_seconds_ago": None,
        }
        assert _capacity_of(running(1), now, max_parallel_tasks=3) == {
            "queued": 0,
            "running": 1,
            "max_parallel_tasks": 3,
            "free_slots": 2,
            "last_activity_seconds_ago": 0,
        }
        assert _capacity_of(running(3), now, max_parallel_tasks=3) == {
            "queued": 0,
            "running": 3,
            "max_parallel_tasks": 3,
            "free_slots": 0,
            "last_activity_seconds_ago": 0,
        }
        assert _capacity_of(running(4), now, max_parallel_tasks=3) == {
            "queued": 0,
            "running": 4,
            "max_parallel_tasks": 3,
            "free_slots": 0,
            "last_activity_seconds_ago": 0,
        }


class TestDigestCapacity:
    def test_capacity_renders_only_when_collected(self):
        with_capacity = _pure_inputs(
            capacity={
                "queued": 2,
                "running": 1,
                "max_parallel_tasks": 3,
                "free_slots": 2,
                "last_activity_seconds_ago": 42,
            }
        )
        without_capacity = _pure_inputs()
        assert (
            json.loads(build_digest(with_capacity))["capacity"],
            "capacity" in json.loads(build_digest(without_capacity)),
        ) == (
            {
                "queued": 2,
                "running": 1,
                "max_parallel_tasks": 3,
                "free_slots": 2,
                "last_activity_seconds_ago": 42,
            },
            False,
        )

    @pytest.mark.asyncio
    async def test_bottleneck_tasks_in_db(self, tmp_path, capacity_clock):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            for title in ("one", "two", "three"):
                task = await _seed_task(env, run_id, title=title)
                await _stamp_task(env, task["id"], created_at=capacity_clock.stamp(0), updated_at=capacity_clock.stamp(0))
            inputs = await collect_digest_inputs(
                env.deps, run_id=run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=2
            )
            parsed = json.loads(build_digest(inputs))
            # The capacity "now" is the collect's last clock call, so the age
            # is exact: ticks consumed so far minus the stamp offset (0s).
            assert parsed["capacity"] == {
                "queued": 3,
                "running": 0,
                "max_parallel_tasks": 2,
                "free_slots": 2,
                "last_activity_seconds_ago": capacity_clock.calls,
            }
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_no_tasks_in_db(self, tmp_path, capacity_clock):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            inputs = await collect_digest_inputs(
                env.deps, run_id=run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=2
            )
            parsed = json.loads(build_digest(inputs))
            assert parsed["capacity"] == {
                "queued": 0,
                "running": 0,
                "max_parallel_tasks": 2,
                "free_slots": 2,
                "last_activity_seconds_ago": None,
            }
        finally:
            await env.close()


# ── D19: suggest_stop action ─────────────────────────────────────────────────


async def _db_messages(env: _Env, run_id: str) -> list[dict]:
    return (await env.pwnagent.list_messages(run_id=run_id)).item["messages"]


class TestSuggestStopAction:
    @pytest.mark.asyncio
    async def test_first_suggestion_applies_without_engaging_the_brake(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm = FakeLLMClient([_actions_payload([{"action": "suggest_stop", "reason": "no progress"}])])
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert result.applied == (AppliedAction(0, "suggest_stop", str(messages[0]["id"])),)
            assert (result.rejected, result.failed, result.error) == ((), False, None)
            assert (
                messages[0]["kind"],
                messages[0]["payload"],
                "a second consecutive suggest_stop" in messages[0]["body"],
            ) == ("text", {"suggest_stop": "no progress"}, True)
            assert [m for m in messages if m["kind"] == "question"] == []
            status = await brake_status(env.hunt_engine, run_id, PwnAgentConfig())
            assert (status.engaged, status.question_id) == (False, None)
            # The next digest tells the model a second consecutive suggestion
            # is required (the marker body states it up front).
            inputs = await collect_digest_inputs(
                env.deps, run_id=run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
            )
            digest_messages = json.loads(build_digest(inputs))["messages"]
            assert "a second consecutive suggest_stop" in digest_messages[-1]["body"]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_second_consecutive_suggestion_engages_the_brake(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm = FakeLLMClient(
                [
                    _actions_payload([{"action": "suggest_stop", "reason": "first reason"}]),
                    _actions_payload([{"action": "suggest_stop", "reason": "second reason"}]),
                ]
            )
            await _turn(env, llm, run_id)
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            questions = [m for m in messages if m["kind"] == "question"]
            assert result.applied == (AppliedAction(0, "suggest_stop", str(questions[0]["id"])),)
            assert (
                questions[0]["author_kind"],
                questions[0]["author"],
                questions[0]["payload"],
                questions[0]["body"],
            ) == (
                "system",
                "system",
                {"brake": "suggest_stop"},
                "Brake: the orchestrator suggested stopping this run twice in a row "
                'with no other action in between. First suggestion: "first reason". '
                'Second suggestion: "second reason". '
                "Reply to this question to continue the run.",
            )
            status = await brake_status(env.hunt_engine, run_id, PwnAgentConfig())
            assert (status.engaged, status.question_id, status.due) == (True, questions[0]["id"], None)
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_intervening_note_resets_the_count(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm = FakeLLMClient(
                [
                    _actions_payload([{"action": "suggest_stop", "reason": "stuck"}]),
                    _actions_payload([{"action": "note", "text": "trying another angle"}]),
                    _actions_payload([{"action": "suggest_stop", "reason": "still stuck"}]),
                ]
            )
            await _turn(env, llm, run_id)
            await _turn(env, llm, run_id)
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert result.applied == (AppliedAction(0, "suggest_stop", str(messages[-1]["id"])),)
            assert messages[-1]["payload"] == {"suggest_stop": "still stuck"}
            assert [m for m in messages if m["kind"] == "question"] == []
            status = await brake_status(env.hunt_engine, run_id, PwnAgentConfig())
            assert (status.engaged, status.question_id) == (False, None)
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_missing_reason_is_rejected(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for([{"action": "suggest_stop"}])
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(RejectedAction(0, "suggest_stop", "invalid action: reason is required"),),
                failed=True,
                error="all actions rejected",
            )
            assert await _db_messages(env, run_id) == []
        finally:
            await env.close()


# ── D2: pinned_model_fallback on the orchestrator request ────────────────────


class TestOrchestratorPinnedFallback:
    """An unroutable orchestrator pin with the fallback on sends the chain's
    own model AND drops the role's effort/thinking (the same shape
    ``UnifiedLLMClient`` builds for its fallback attempts: all four cleared)."""

    @pytest.mark.asyncio
    async def test_unusable_pin_with_fallback_clears_provider_model_effort_and_thinking(
        self, tmp_path, monkeypatch
    ):
        # Isolated [ai]: no provider key, bare ids -> `anthropic/claude-x#high`
        # is a native pin whose provider is NOT configured.
        config_dir = tmp_path / "ai-config"
        config_dir.mkdir()
        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
        for var in (
            "PWNPROXY_AI_PROVIDER",
            "PWNPROXY_AI_FALLBACK_CHAIN",
            "PWNPROXY_AI_OPENAI_API_KEY",
            "PWNPROXY_AI_ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
        ):
            monkeypatch.delenv(var, raising=False)
        (config_dir / "config.toml").write_text('[ai.openai]\nmodel_ids = "bare"\n', encoding="utf-8")

        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            await env.agents_store.update_agent(
                "orchestrator",
                model="anthropic/claude-x#high",
                llm={"provider": None, "model": None, "effort": None, "thinking": "on"},
            )
            deps = OrchestratorDeps(
                pwnagent=env.pwnagent,
                hunt=env.hunt,
                agents=env.agents_store,
                get_scope=lambda: SCOPE,
                pinned_model_fallback=True,
            )
            llm = FakeLLMClient([_actions_payload([])])
            result = await run_orchestrator_turn(
                deps, llm, run_id=run_id, trigger="kickoff", trigger_ref=None, max_parallel_tasks=3
            )
            sent = llm.calls[0]
            assert (
                result.failed,
                result.error,
                (sent.provider, sent.model, sent.effort, sent.thinking),
                sent.pinned_fallback,
            ) == (False, None, (None, None, None, None), True)
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_usable_orchestrator_request_marks_effort_resolved(self, tmp_path, monkeypatch):
        config_dir = tmp_path / "ai-config"
        config_dir.mkdir()
        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
        for var in (
            "PWNPROXY_AI_PROVIDER",
            "PWNPROXY_AI_FALLBACK_CHAIN",
            "PWNPROXY_AI_OPENAI_API_KEY",
            "PWNPROXY_AI_ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
        ):
            monkeypatch.delenv(var, raising=False)
        (config_dir / "config.toml").write_text(
            '[ai]\nprovider = "openai"\n'
            '[ai.openai]\nmodel = "vendor/model-a"\napi_key = "sk-test-openai-0000000000"\n'
            'base_url = "https://openrouter.ai/api/v1"\n',
            encoding="utf-8",
        )
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            # An orchestrator with its own llm pin: provider/model/effort go on
            # the request and effort_resolved marks the route decision.
            await env.agents_store.update_agent(
                "orchestrator",
                llm={"provider": "openai", "model": "vendor/model-a", "effort": "high", "thinking": None},
            )
            deps = OrchestratorDeps(
                pwnagent=env.pwnagent,
                hunt=env.hunt,
                agents=env.agents_store,
                get_scope=lambda: SCOPE,
            )
            llm = FakeLLMClient([_actions_payload([])])
            result = await run_orchestrator_turn(
                deps, llm, run_id=run_id, trigger="kickoff", trigger_ref=None, max_parallel_tasks=3
            )
            sent = llm.calls[0]
            assert (
                result.failed,
                (sent.provider, sent.model, sent.effort, sent.thinking),
                sent.effort_resolved,
            ) == (False, ("openai", "vendor/model-a", "high", None), True)

            # All-default orchestrator: nothing pinned, the chain decides
            # provider/model, but the route effort decision is still marked.
            await env.agents_store.update_agent(
                "orchestrator",
                llm={"provider": None, "model": None, "effort": None, "thinking": None},
            )
            llm_default = FakeLLMClient([_actions_payload([])])
            result_default = await run_orchestrator_turn(
                deps, llm_default, run_id=run_id, trigger="kickoff", trigger_ref=None, max_parallel_tasks=3
            )
            sent_default = llm_default.calls[0]
            assert (
                result_default.failed,
                (sent_default.provider, sent_default.model, sent_default.effort, sent_default.thinking),
                sent_default.effort_resolved,
            ) == (False, (None, None, None, None), True)
        finally:
            await env.close()


# ── 2.12a: YOLO — the orchestrator decides, nobody waits ─────────────────────


def _yolo_result(responses: list[LLMResponse], applied=(), rejected=(), failed=False, error=None):
    return OrchestratorTurnResult(
        applied=tuple(applied),
        rejected=tuple(rejected),
        dispatched_task_ids=(),
        responses=tuple(responses),
        failed=failed,
        error=error,
    )


class TestYoloOrchestratorDecides:
    @pytest.mark.asyncio
    async def test_yolo_ask_human_posts_answer_and_follows_up_with_the_decision(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run(run_mode="yolo")
            seeded = await _seed_task(env, run_id, status="in_progress")
            ask = _actions_payload(
                [{"action": "ask_human", "question": "which account?", "task_id": seeded["id"][:8]}]
            )
            decide = _actions_payload([{"action": "note", "text": "I will test the customer account"}])
            llm = FakeLLMClient([ask, decide])
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            decision_id = messages[2]["id"]
            assert result == _yolo_result(
                [
                    LLMResponse(text=ask, provider="fake", model="fake-1"),
                    LLMResponse(text=decide, provider="fake", model="fake-1"),
                ],
                applied=(
                    AppliedAction(0, "ask_human", str(messages[0]["id"])),
                    AppliedAction(1, "note", str(decision_id)),
                ),
            )
            assert [
                (m["kind"], m["author_kind"], m["author"], m["body"], m["task_id"]) for m in messages
            ] == [
                ("question", "agent", "orchestrator", "which account?", seeded["id"]),
                (
                    "text",
                    "system",
                    "orchestrator-mode",
                    "No person is available in YOLO mode. Decide with what you have.",
                    seeded["id"],
                ),
                ("text", "agent", "orchestrator", "I will test the customer account", None),
            ]
            assert (await _db_tasks(env, run_id))[0]["status"] == "in_progress"
            assert llm.call_kwargs == [
                {"workflow": "pwnagent", "operation": "orchestrator_turn", "agent": "orchestrator"},
                {"workflow": "pwnagent", "operation": "orchestrator_yolo_followup", "agent": "orchestrator"},
            ]
            followup = llm.calls[1].messages
            assert (
                [m.role for m in followup],
                followup[-1].content
                == "In YOLO mode no person is available to answer these questions you asked:\n"
                f"- question {messages[0]['id']}: which account?\n"
                "Decide with what you have and reply with the actions that carry out your "
                'decision, including a "note" action stating the decision.',
            ) == (["system", "user", "assistant", "user"], True)
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_yolo_second_ask_human_in_followup_is_rejected_without_another_call(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run(run_mode="yolo")
            ask = _actions_payload([{"action": "ask_human", "question": "which account?"}])
            again = _actions_payload([{"action": "ask_human", "question": "still which account?"}])
            llm = FakeLLMClient([ask, again])
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert result == _yolo_result(
                [
                    LLMResponse(text=ask, provider="fake", model="fake-1"),
                    LLMResponse(text=again, provider="fake", model="fake-1"),
                ],
                applied=(AppliedAction(0, "ask_human", str(messages[0]["id"])),),
                rejected=(RejectedAction(1, "ask_human", "no person is available in yolo mode"),),
            )
            assert len(llm.calls) == 2
            assert [m["kind"] for m in messages] == ["question", "text", "text"]
            assert [m["body"] for m in messages[1:]] == [
                "No person is available in YOLO mode. Decide with what you have.",
                "The orchestrator did not decide; the run continues without an answer.",
            ]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_no_call_is_made_when_the_first_reply_used_all_eight_slots(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run(run_mode="yolo")
            first = _actions_payload(
                [
                    {"action": "ask_human", "question": "which account?"},
                    *[{"action": "note", "text": f"step {n}"} for n in range(7)],
                ]
            )
            llm = FakeLLMClient([first])
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert (
                len(llm.calls),
                [a.action for a in result.applied],
                result.rejected,
                result.failed,
                result.error,
            ) == (1, ["ask_human"] + ["note"] * 7, (), False, None)
            assert (len(messages), messages[-1]["body"]) == (
                10,
                "The orchestrator did not decide; the run continues without an answer.",
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_caps_are_shared_across_the_two_yolo_replies(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run(run_mode="yolo")
            first = _actions_payload(
                [
                    {"action": "ask_human", "question": "which account?"},
                    *[
                        {
                            "action": "create_task",
                            "role": role,
                            "title": f"first-{n}",
                            "host": host,
                            "acceptance": _ACC,
                        }
                        for n, (role, host) in enumerate(
                            (
                                ("api-audit", "a.example.com"),
                                ("api-audit", "b.example.com"),
                                ("web-vulns", "a.example.com"),
                            )
                        )
                    ],
                ]
            )
            second = _actions_payload(
                [
                    {"action": "note", "text": "still going"},
                    {
                        "action": "create_task",
                        "role": "web-vulns",
                        "title": "second",
                        "host": "b.example.com",
                        "acceptance": _ACC,
                    },
                ]
            )
            llm = FakeLLMClient([first, second])
            result = await _turn(env, llm, run_id)
            assert (
                [a.action for a in result.applied],
                [(r.index, r.action, r.reason) for r in result.rejected],
            ) == (
                ["ask_human", "create_task", "create_task", "create_task", "note"],
                [(5, "create_task", "create_task limit exceeded")],
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_followup_llm_error_keeps_first_actions_and_does_not_fail_the_turn(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run(run_mode="yolo")
            ask = _actions_payload([{"action": "ask_human", "question": "which account?"}])
            llm = FakeLLMClient([ask, LLMError("provider down")])
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert result == _yolo_result(
                [LLMResponse(text=ask, provider="fake", model="fake-1")],
                applied=(AppliedAction(0, "ask_human", str(messages[0]["id"])),),
            )
            assert (messages[1]["body"], messages[2]["body"]) == (
                "No person is available in YOLO mode. Decide with what you have.",
                "The orchestrator did not decide; the run continues without an answer.",
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_followup_turn_cost_cap_exception_propagates(self, tmp_path):
        from pwnproxy.services.pwnagent.metering import TurnCostCapReached

        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run(run_mode="yolo")
            ask = _actions_payload([{"action": "ask_human", "question": "which account?"}])
            llm = FakeLLMClient([ask, TurnCostCapReached("cap reached")])
            with pytest.raises(TurnCostCapReached):
                await _turn(env, llm, run_id)
            assert len(llm.calls) == 2
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_run_closing_in_first_reply_actions_skips_the_followup(self, tmp_path, monkeypatch):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run(run_mode="yolo")
            original_post = env.pwnagent.post_message

            async def closing_post(*args, **kwargs):
                posted = await original_post(*args, **kwargs)
                if kwargs.get("kind") == "question":
                    await env.hunt.close_run(run_id, status="completed")
                return posted

            monkeypatch.setattr(env.pwnagent, "post_message", closing_post)
            llm, reply = _llm_for([{"action": "ask_human", "question": "which account?"}])
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert (len(llm.calls), result.failed, result.error) == (1, True, "run closed")
            assert [m["kind"] for m in messages] == ["question"]
            assert result.responses == (LLMResponse(text=reply, provider="fake", model="fake-1"),)
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_followup_invalid_reply_keeps_first_actions_and_posts_no_decision(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run(run_mode="yolo")
            ask = _actions_payload([{"action": "ask_human", "question": "which account?"}])
            llm = FakeLLMClient([ask, "not json at all"])
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            assert result == _yolo_result(
                [
                    LLMResponse(text=ask, provider="fake", model="fake-1"),
                    LLMResponse(text="not json at all", provider="fake", model="fake-1"),
                ],
                applied=(AppliedAction(0, "ask_human", str(messages[0]["id"])),),
            )
            assert (messages[1]["body"], messages[2]["body"]) == (
                "No person is available in YOLO mode. Decide with what you have.",
                "The orchestrator did not decide; the run continues without an answer.",
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_yolo_system_prompt_tells_the_orchestrator_to_decide_itself(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run(run_mode="yolo")
            llm = FakeLLMClient([_actions_payload([])])
            await _turn(env, llm, run_id)
            system = llm.calls[0].messages[0].content
            assert (
                "- This run is YOLO: no person will answer. Decide yourself with what you "
                'have, so ask `ask_human` rarely -- only when nothing in the digest lets you choose.'
                in system,
                "This run is YOLO" in llm.calls[0].messages[0].content,
            ) == (True, True)
            # The null-mode run keeps the prompt byte-identical to today's.
            run_plain = await env.make_run()
            plain = FakeLLMClient([_actions_payload([])])
            await _turn(env, plain, run_plain)
            assert "This run is YOLO" not in plain.calls[0].messages[0].content
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_ask_me_and_null_mode_still_wait_for_a_person(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            for mode in ("ask_me", None):
                run_id = await env.make_run(run_mode=mode)
                seeded = await _seed_task(env, run_id, status="in_progress")
                llm, reply = _llm_for(
                    [{"action": "ask_human", "question": "which account?", "task_id": seeded["id"][:8]}]
                )
                result = await _turn(env, llm, run_id)
                messages = await _db_messages(env, run_id)
                assert (result, len(llm.calls), messages[0]["kind"], messages[0]["task_id"]) == (
                    _expected_result(reply, applied=(AppliedAction(0, "ask_human", str(messages[0]["id"])),)),
                    1,
                    "question",
                    seeded["id"],
                )
                assert (await _db_tasks(env, run_id))[0]["status"] == "awaiting_human"
        finally:
            await env.close()


class TestFinishRunAction:
    @pytest.mark.asyncio
    async def test_finish_run_closes_the_run_as_completed_with_end_reason_finished(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for([{"action": "finish_run", "summary": "All hosts covered."}])
            result = await _turn(env, llm, run_id)
            run = (await env.hunt.get_run(run_id)).item
            assert result == _expected_result(
                reply, applied=(AppliedAction(0, "finish_run", run_id),)
            )
            assert (
                run["status"],
                run["end_reason"],
                run["summary"],
                run["ended_at"] is not None,
            ) == ("completed", "finished", "All hosts covered.", True)
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_open_task_refuses_and_changes_nothing(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            await _seed_task(env, run_id, status="in_progress")
            llm, reply = _llm_for([{"action": "finish_run", "summary": "All hosts covered."}])
            result = await _turn(env, llm, run_id)
            run = (await env.hunt.get_run(run_id)).item
            assert result == _expected_result(
                reply,
                rejected=(
                    RejectedAction(
                        0,
                        "finish_run",
                        "Cannot finish the run: Open tasks remain: finish, discard or assign "
                        "them before the run can finish. (1)",
                    ),
                ),
                failed=True,
                error="all actions rejected",
            )
            assert (run["status"], run["end_reason"], run["summary"]) == ("running", None, None)
            assert (await _db_tasks(env, run_id))[0]["status"] == "in_progress"
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_task_created_earlier_in_the_same_reply_blocks_the_finish(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for(
                [
                    {
                        "action": "create_task",
                        "role": "api-audit",
                        "title": "audit the api",
                        "host": "api.example.com",
                        "acceptance": _ACC,
                    },
                    {"action": "finish_run", "summary": "All hosts covered."},
                ]
            )
            result = await _turn(env, llm, run_id)
            tasks = await _db_tasks(env, run_id)
            run = (await env.hunt.get_run(run_id)).item
            assert result == _expected_result(
                reply,
                applied=(AppliedAction(0, "create_task", tasks[0]["id"]),),
                rejected=(
                    RejectedAction(
                        1,
                        "finish_run",
                        "Cannot finish the run: Open tasks remain: finish, discard or assign "
                        "them before the run can finish. (1)",
                    ),
                ),
                failed=False,
                error=None,
            )
            assert (len(tasks), tasks[0]["status"], run["status"]) == (1, "proposed", "running")
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_a_person_message_after_the_digest_blocks_the_finish(self, tmp_path, monkeypatch):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            original_generate = FakeLLMClient.generate

            async def writing_generate(self, *args, **kwargs):
                await env.pwnagent.post_human_message(
                    run_id, participant="eric", text="wait, check the admin host"
                )
                return await original_generate(self, *args, **kwargs)

            monkeypatch.setattr(FakeLLMClient, "generate", writing_generate)
            llm, reply = _llm_for([{"action": "finish_run", "summary": "All hosts covered."}])
            result = await _turn(env, llm, run_id)
            run = (await env.hunt.get_run(run_id)).item
            assert result == _expected_result(
                reply,
                rejected=(
                    RejectedAction(0, "finish_run", "a person wrote a new message; read it first"),
                ),
                failed=True,
                error="all actions rejected",
            )
            assert (run["status"], run["end_reason"], run["summary"]) == ("running", None, None)
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_action_after_finish_run_is_rejected_run_closed_and_the_turn_succeeds(
        self, tmp_path
    ):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for(
                [
                    {"action": "finish_run", "summary": "All hosts covered."},
                    {"action": "note", "text": "after the finish"},
                ]
            )
            result = await _turn(env, llm, run_id)
            run = (await env.hunt.get_run(run_id)).item
            assert result == _expected_result(
                reply,
                applied=(AppliedAction(0, "finish_run", run_id),),
                rejected=(RejectedAction(1, "note", "run closed"),),
                failed=False,
                error=None,
            )
            assert (run["status"], run["end_reason"], run["summary"]) == (
                "completed",
                "finished",
                "All hosts covered.",
            )
            assert await _db_messages(env, run_id) == []
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_yolo_makes_no_follow_up_after_finishing(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run(run_mode="yolo")
            reply = _actions_payload(
                [
                    {"action": "finish_run", "summary": "All hosts covered."},
                    {"action": "ask_human", "question": "which account?"},
                ]
            )
            llm = FakeLLMClient([reply])
            result = await _turn(env, llm, run_id)
            run = (await env.hunt.get_run(run_id)).item
            assert len(llm.calls) == 1
            assert result == _yolo_result(
                [LLMResponse(text=reply, provider="fake", model="fake-1")],
                applied=(AppliedAction(0, "finish_run", run_id),),
                rejected=(RejectedAction(1, "ask_human", "run closed"),),
            )
            assert await _db_messages(env, run_id) == []
            assert (run["status"], run["end_reason"], run["summary"]) == (
                "completed",
                "finished",
                "All hosts covered.",
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_a_person_message_beyond_the_first_page_still_blocks_the_finish(
        self, tmp_path, monkeypatch
    ):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            original_generate = FakeLLMClient.generate

            async def writing_generate(self, *args, **kwargs):
                # More than one page of progress rows posted WHILE the model
                # is answering (so the digest could not have included them),
                # then the person's message: only a full walk sees it.
                for number in range(600):
                    await env.pwnagent.post_message(
                        run_id,
                        author_kind="agent",
                        author="api-audit",
                        kind="progress",
                        body=f"step {number}",
                    )
                await env.pwnagent.post_human_message(
                    run_id, participant="eric", text="wait, check the admin host"
                )
                return await original_generate(self, *args, **kwargs)

            monkeypatch.setattr(FakeLLMClient, "generate", writing_generate)
            # A single oldest-first page of 500 rows would never reach the
            # person's message: the walk must page through every message.
            llm, reply = _llm_for([{"action": "finish_run", "summary": "All hosts covered."}])
            result = await _turn(env, llm, run_id)
            run = (await env.hunt.get_run(run_id)).item
            assert result == _expected_result(
                reply,
                rejected=(
                    RejectedAction(0, "finish_run", "a person wrote a new message; read it first"),
                ),
                failed=True,
                error="all actions rejected",
            )
            assert (run["status"], run["end_reason"], run["summary"]) == ("running", None, None)
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_missing_summary_is_rejected(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for([{"action": "finish_run"}])
            result = await _turn(env, llm, run_id)
            run = (await env.hunt.get_run(run_id)).item
            assert result == _expected_result(
                reply,
                rejected=(RejectedAction(0, "finish_run", "invalid action: summary is required"),),
                failed=True,
                error="all actions rejected",
            )
            assert (run["status"], run["end_reason"]) == ("running", None)
        finally:
            await env.close()


#: The three hosts of the correction tests; ``*.example.com`` is in scope.
_CORRECTION_HOSTS = ("a.example.com", "b.example.com", "c.example.com")
_ACCEPTANCE_REQUIRED = "acceptance is required: 1 to 6 {id, text} criteria"


def _creates_without_acceptance() -> list[dict]:
    """Three ``create_task`` actions, none carrying an ``acceptance``."""
    return [
        {"action": "create_task", "role": "api-audit", "title": f"task {n}", "host": host}
        for n, host in enumerate(_CORRECTION_HOSTS)
    ]


def _creates_with_acceptance() -> list[dict]:
    """The same three actions with the missing ``acceptance`` filled in."""
    return [{**item, "acceptance": _ACC} for item in _creates_without_acceptance()]


_REVIEWER_ROLE_REFUSAL = "role reviewer is not assignable: reviews are created by code"


def _correction_message(
    rejections: list[tuple[str, str]],
    applied: list[str] | None = None,
    *,
    acceptance_hint: bool = True,
) -> str:
    """The exact user message the one correction call carries.

    *applied* names the actions of the turn that already ran, in order; the
    ``acceptance`` example is present only when an ``acceptance`` rejection
    happened (``acceptance_hint``).
    """
    lines = (
        [
            "These actions from your previous reply were already applied and must NOT be "
            "repeated, because the server already ran them:",
            *[f"- {action}" for action in applied],
            "No action from the rejected ones below was applied. The rejected actions were:",
        ]
        if applied
        else ["None of the actions in your previous reply was applied. The rejected actions were:"]
    )
    lines += [
        *[f"- {action}: {reason}" for action, reason in rejections],
        'Reply with the complete corrected JSON object {"actions": [...]} and nothing else, '
        "with only the corrected or alternative actions.",
        "Reviews are created by the server when a task closes as a candidate; "
        "never create a task for the reviewer role.",
    ]
    if acceptance_hint:
        lines.append(
            'Every create_task needs a non-empty "acceptance": 1 to 6 criteria, for example '
            '"acceptance": [{"id": "c1", "text": "the answer is recorded"}].'
        )
    return "\n".join(lines)


class TestAcceptanceCorrection:
    @pytest.mark.asyncio
    async def test_three_rejected_creates_get_one_correction_and_all_three_apply(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            first = _actions_payload(_creates_without_acceptance())
            corrected = _actions_payload(_creates_with_acceptance())
            llm = FakeLLMClient([first, corrected])
            result = await _turn(env, llm, run_id)
            tasks = await _db_tasks(env, run_id)
            assert result == _yolo_result(
                [
                    LLMResponse(text=first, provider="fake", model="fake-1"),
                    LLMResponse(text=corrected, provider="fake", model="fake-1"),
                ],
                applied=tuple(
                    AppliedAction(3 + i, "create_task", task["id"]) for i, task in enumerate(tasks)
                ),
                rejected=tuple(
                    RejectedAction(i, "create_task", _ACCEPTANCE_REQUIRED) for i in range(3)
                ),
            )
            assert llm.call_kwargs == [
                {"workflow": "pwnagent", "operation": "orchestrator_turn", "agent": "orchestrator"},
                {"workflow": "pwnagent", "operation": "orchestrator_correction", "agent": "orchestrator"},
            ]
            correction = llm.calls[1].messages
            assert (
                [m.role for m in correction],
                [m.content for m in correction[2:]],
                [(t["role"], t["title"], t["host"], t["status"]) for t in tasks],
            ) == (
                ["system", "user", "assistant", "user"],
                [
                    first,
                    _correction_message([("create_task", _ACCEPTANCE_REQUIRED)] * 3),
                ],
                [("api-audit", f"task {n}", host, "proposed") for n, host in enumerate(_CORRECTION_HOSTS)],
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_a_correction_that_fails_again_ends_with_all_actions_rejected(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            first = _actions_payload(_creates_without_acceptance())
            again = _actions_payload(_creates_without_acceptance())
            llm = FakeLLMClient([first, again])
            result = await _turn(env, llm, run_id)
            assert result == _yolo_result(
                [
                    LLMResponse(text=first, provider="fake", model="fake-1"),
                    LLMResponse(text=again, provider="fake", model="fake-1"),
                ],
                rejected=tuple(
                    RejectedAction(i, "create_task", _ACCEPTANCE_REQUIRED)
                    for i in range(6)
                ),
                failed=True,
                error="all actions rejected",
            )
            assert (len(llm.calls), await _db_tasks(env, run_id)) == (2, [])
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_llm_error_on_the_correction_keeps_the_paid_response_and_fails(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            first = _actions_payload(_creates_without_acceptance())
            llm = FakeLLMClient([first, LLMError("provider down")])
            result = await _turn(env, llm, run_id)
            assert result == _yolo_result(
                [LLMResponse(text=first, provider="fake", model="fake-1")],
                rejected=tuple(
                    RejectedAction(i, "create_task", _ACCEPTANCE_REQUIRED) for i in range(3)
                ),
                failed=True,
                error="all actions rejected",
            )
            assert (len(llm.calls), await _db_tasks(env, run_id)) == (2, [])
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_a_rejection_for_another_reason_makes_no_correction_call(self, tmp_path):
        """Nothing applied and a rejection for scope: TWO calls, turn failed.

        Rule of 1-ene-2027: nothing applied and ANY rejection gets the one
        correction call. The corrected reply here insists on a host outside
        the scope, so the strict scope gate rejects it too: nothing is
        created and the turn ends "all actions rejected".
        """
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            out_of_scope = {
                "action": "create_task",
                "acceptance": _ACC,
                "role": "api-audit",
                "title": "x",
                "host": "evil.org",
            }
            first = _actions_payload([out_of_scope])
            corrected = _actions_payload([out_of_scope])
            llm = FakeLLMClient([first, corrected])
            result = await _turn(env, llm, run_id)
            assert result == _yolo_result(
                [
                    LLMResponse(text=first, provider="fake", model="fake-1"),
                    LLMResponse(text=corrected, provider="fake", model="fake-1"),
                ],
                rejected=(
                    RejectedAction(0, "create_task", "host out of scope (out_of_scope)"),
                    RejectedAction(1, "create_task", "host out of scope (out_of_scope)"),
                ),
                failed=True,
                error="all actions rejected",
            )
            assert (
                llm.call_kwargs,
                llm.calls[1].messages[-1].content,
                await _db_tasks(env, run_id),
            ) == (
                [
                    {"workflow": "pwnagent", "operation": "orchestrator_turn", "agent": "orchestrator"},
                    {
                        "workflow": "pwnagent",
                        "operation": "orchestrator_correction",
                        "agent": "orchestrator",
                    },
                ],
                _correction_message(
                    [("create_task", "host out of scope (out_of_scope)")], acceptance_hint=False
                ),
                [],
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_corrected_action_out_of_scope_is_rejected_and_creates_nothing(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            first = _actions_payload(_creates_without_acceptance())
            corrected = _actions_payload(
                [_creates_with_acceptance()[0], {**_creates_with_acceptance()[1], "host": "evil.org"}]
            )
            llm = FakeLLMClient([first, corrected])
            result = await _turn(env, llm, run_id)
            tasks = await _db_tasks(env, run_id)
            assert result == _yolo_result(
                [
                    LLMResponse(text=first, provider="fake", model="fake-1"),
                    LLMResponse(text=corrected, provider="fake", model="fake-1"),
                ],
                applied=(AppliedAction(3, "create_task", tasks[0]["id"]),),
                rejected=(
                    RejectedAction(0, "create_task", _ACCEPTANCE_REQUIRED),
                    RejectedAction(1, "create_task", _ACCEPTANCE_REQUIRED),
                    RejectedAction(2, "create_task", _ACCEPTANCE_REQUIRED),
                    RejectedAction(4, "create_task", "host out of scope (out_of_scope)"),
                ),
            )
            assert [(t["title"], t["host"]) for t in tasks] == [("task 0", "a.example.com")]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_correction_with_an_empty_action_list_fails_the_turn(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            first = _actions_payload(_creates_without_acceptance())
            empty = _actions_payload([])
            llm = FakeLLMClient([first, empty])
            result = await _turn(env, llm, run_id)
            assert result == _yolo_result(
                [
                    LLMResponse(text=first, provider="fake", model="fake-1"),
                    LLMResponse(text=empty, provider="fake", model="fake-1"),
                ],
                rejected=tuple(
                    RejectedAction(i, "create_task", _ACCEPTANCE_REQUIRED) for i in range(3)
                ),
                failed=True,
                error="all actions rejected",
            )
            assert (len(llm.calls), await _db_tasks(env, run_id)) == (2, [])
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_a_partial_reply_gets_corrected_and_the_applied_action_is_not_repeated(self, tmp_path):
        """Live run, turn 7: a close_task applied alongside two rejected creates.

        Rule of 1-ene-2027: an ``acceptance`` rejection earns the one correction
        call even when other actions of the reply did apply. The applied
        ``close_task`` (the discard) is named in the message and never
        repeated; the two rejected creates come back corrected and apply at
        indexes 1 and 2, after the applied 0.
        """
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            seeded = await _seed_task(env, run_id, status="in_progress")
            first = _actions_payload(
                [
                    {
                        "action": "close_task",
                        "task_id": seeded["id"],
                        "status": "discarded",
                        "summary": "duplicate of an earlier line",
                    },
                    *_creates_without_acceptance()[:2],
                ]
            )
            corrected = _actions_payload(_creates_with_acceptance()[:2])
            llm = FakeLLMClient([first, corrected])
            result = await _turn(env, llm, run_id)
            tasks = await _db_tasks(env, run_id)
            created = [task for task in tasks if task["id"] != seeded["id"]]
            assert result == _yolo_result(
                [
                    LLMResponse(text=first, provider="fake", model="fake-1"),
                    LLMResponse(text=corrected, provider="fake", model="fake-1"),
                ],
                applied=(
                    AppliedAction(0, "close_task", seeded["id"]),
                    # Indexes continue after the first reply's three actions.
                    AppliedAction(3, "create_task", created[0]["id"]),
                    AppliedAction(4, "create_task", created[1]["id"]),
                ),
                rejected=(
                    RejectedAction(1, "create_task", _ACCEPTANCE_REQUIRED),
                    RejectedAction(2, "create_task", _ACCEPTANCE_REQUIRED),
                ),
            )
            assert (
                llm.call_kwargs,
                llm.calls[1].messages[-1].content,
                [(t["title"], t["host"], t["status"]) for t in created],
                next(task["status"] for task in tasks if task["id"] == seeded["id"]),
            ) == (
                [
                    {"workflow": "pwnagent", "operation": "orchestrator_turn", "agent": "orchestrator"},
                    {
                        "workflow": "pwnagent",
                        "operation": "orchestrator_correction",
                        "agent": "orchestrator",
                    },
                ],
                _correction_message(
                    [("create_task", _ACCEPTANCE_REQUIRED)] * 2, ["close_task"]
                ),
                [("task 0", "a.example.com", "proposed"), ("task 1", "b.example.com", "proposed")],
                "discarded",
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_a_single_reviewer_create_is_corrected_with_another_valid_role(self, tmp_path):
        """Live run, turn 8: the only action was a ``create_task`` for the reviewer.

        Nothing applied and the rejection is not about ``acceptance``, so the
        one correction call happens; the corrected create names a valid role
        and applies. The example about ``acceptance`` is not in that message.
        """
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            first = _actions_payload(
                [
                    {
                        "action": "create_task",
                        "acceptance": _ACC,
                        "role": "reviewer",
                        "title": "review the credential stuffing candidate",
                        "host": "a.example.com",
                    }
                ]
            )
            corrected = _actions_payload(
                [
                    {
                        "action": "create_task",
                        "acceptance": _ACC,
                        "role": "api-audit",
                        "title": "test the credential stuffing candidate",
                        "host": "a.example.com",
                    }
                ]
            )
            llm = FakeLLMClient([first, corrected])
            result = await _turn(env, llm, run_id)
            tasks = await _db_tasks(env, run_id)
            assert result == _yolo_result(
                [
                    LLMResponse(text=first, provider="fake", model="fake-1"),
                    LLMResponse(text=corrected, provider="fake", model="fake-1"),
                ],
                applied=(AppliedAction(1, "create_task", tasks[0]["id"]),),
                rejected=(RejectedAction(0, "create_task", _REVIEWER_ROLE_REFUSAL),),
            )

            assert (
                llm.call_kwargs,
                llm.calls[1].messages[-1].content,
                [(t["role"], t["title"], t["host"], t["status"]) for t in tasks],
            ) == (
                [
                    {"workflow": "pwnagent", "operation": "orchestrator_turn", "agent": "orchestrator"},
                    {
                        "workflow": "pwnagent",
                        "operation": "orchestrator_correction",
                        "agent": "orchestrator",
                    },
                ],
                _correction_message(
                    [("create_task", _REVIEWER_ROLE_REFUSAL)], acceptance_hint=False
                ),
                [
                    (
                        "api-audit",
                        "test the credential stuffing candidate",
                        "a.example.com",
                        "proposed",
                    )
                ],
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_a_partial_reply_with_an_empty_correction_keeps_what_applied(self, tmp_path):
        """A correction that comes back empty after something applied: turn fine."""
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            seeded = await _seed_task(env, run_id, status="in_progress")
            first = _actions_payload(
                [
                    {
                        "action": "close_task",
                        "task_id": seeded["id"],
                        "status": "discarded",
                        "summary": "duplicate of an earlier line",
                    },
                    *_creates_without_acceptance()[:2],
                ]
            )
            corrected = _actions_payload([])
            llm = FakeLLMClient([first, corrected])
            result = await _turn(env, llm, run_id)
            tasks = await _db_tasks(env, run_id)
            assert result == _yolo_result(
                [
                    LLMResponse(text=first, provider="fake", model="fake-1"),
                    LLMResponse(text=corrected, provider="fake", model="fake-1"),
                ],
                applied=(AppliedAction(0, "close_task", seeded["id"]),),
                rejected=(
                    RejectedAction(1, "create_task", _ACCEPTANCE_REQUIRED),
                    RejectedAction(2, "create_task", _ACCEPTANCE_REQUIRED),
                ),
                failed=False,
                error=None,
            )
            assert (
                len(llm.calls),
                [(t["id"], t["status"]) for t in tasks],
            ) == (2, [(seeded["id"], "discarded")])
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_a_first_reply_that_applied_nothing_leaves_the_whole_eight_slots_to_the_correction(
        self, tmp_path
    ):
        """The cap counts APPLIED actions, not positions.

        Eight ``create_task`` rejected for ``acceptance`` take no slot: the
        correction reply brings three valid creates and all three apply at
        indexes 8, 9 and 10 (the indexes keep continuing, the cap does not
        count them).
        """
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            first = _actions_payload(
                [
                    {
                        "action": "create_task",
                        "role": "api-audit",
                        "title": f"rejected {n}",
                        "host": f"h{n}.example.com",
                    }
                    for n in range(8)
                ]
            )
            corrected = _actions_payload(_creates_with_acceptance())
            llm = FakeLLMClient([first, corrected])
            result = await _turn(env, llm, run_id)
            tasks = await _db_tasks(env, run_id)
            assert result == _yolo_result(
                [
                    LLMResponse(text=first, provider="fake", model="fake-1"),
                    LLMResponse(text=corrected, provider="fake", model="fake-1"),
                ],
                applied=tuple(
                    AppliedAction(8 + i, "create_task", task["id"]) for i, task in enumerate(tasks)
                ),
                rejected=tuple(
                    RejectedAction(i, "create_task", _ACCEPTANCE_REQUIRED) for i in range(8)
                ),
            )
            assert (
                len(llm.calls),
                [(t["title"], t["host"]) for t in tasks],
            ) == (
                2,
                [(f"task {n}", host) for n, host in enumerate(_CORRECTION_HOSTS)],
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_the_create_task_cap_continues_into_the_correction(self, tmp_path):
        """Two creates applied, one rejected; the correction sends two more."""
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            first = _actions_payload(
                [
                    *_creates_with_acceptance()[:2],
                    {**_creates_without_acceptance()[2], "host": "d.example.com"},
                ]
            )
            corrected = _actions_payload(
                [
                    {
                        "action": "create_task",
                        "acceptance": _ACC,
                        "role": "api-audit",
                        "title": "task 3",
                        "host": "c.example.com",
                    },
                    {
                        "action": "create_task",
                        "acceptance": _ACC,
                        "role": "api-audit",
                        "title": "task 4",
                        "host": "e.example.com",
                    },
                ]
            )
            llm = FakeLLMClient([first, corrected])
            result = await _turn(env, llm, run_id)
            tasks = await _db_tasks(env, run_id)
            assert result == _yolo_result(
                [
                    LLMResponse(text=first, provider="fake", model="fake-1"),
                    LLMResponse(text=corrected, provider="fake", model="fake-1"),
                ],
                applied=tuple(
                    AppliedAction(i, "create_task", task["id"])
                    if i < 2
                    else AppliedAction(3, "create_task", task["id"])
                    for i, task in enumerate(tasks)
                ),
                rejected=(
                    RejectedAction(2, "create_task", _ACCEPTANCE_REQUIRED),
                    RejectedAction(4, "create_task", "create_task limit exceeded"),
                ),
            )
            assert [(t["title"], t["host"]) for t in tasks] == [
                ("task 0", "a.example.com"),
                ("task 1", "b.example.com"),
                ("task 3", "c.example.com"),
            ]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_applied_actions_with_a_scope_rejection_make_no_correction_call(self, tmp_path):
        """Something applied and no ``acceptance`` rejection: one call, as before."""
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for(
                [
                    *_creates_with_acceptance()[:2],
                    {
                        "action": "create_task",
                        "acceptance": _ACC,
                        "role": "api-audit",
                        "title": "task 2",
                        "host": "evil.org",
                    },
                ]
            )
            result = await _turn(env, llm, run_id)
            tasks = await _db_tasks(env, run_id)
            assert result == _expected_result(
                reply,
                applied=tuple(AppliedAction(i, "create_task", task["id"]) for i, task in enumerate(tasks)),
                rejected=(RejectedAction(2, "create_task", "host out of scope (out_of_scope)"),),
            )
            assert (
                len(llm.calls),
                [(t["title"], t["host"]) for t in tasks],
            ) == (1, [("task 0", "a.example.com"), ("task 1", "b.example.com")])
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_correction_message_lists_every_rejection_of_the_turn_in_order(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            first = _actions_payload(
                [
                    {"action": "create_task", "role": "api-audit", "title": "task 0", "host": "a.example.com"},
                    {
                        "action": "create_task",
                        "acceptance": _ACC,
                        "role": "api-audit",
                        "title": "task 1",
                        "host": "evil.org",
                    },
                    # Third slot to push the correction's indexes past the
                    # first reply's two (rule of 1-ene-2027: indexes continue).
                    {"action": "note", "text": "noted before the correction"},
                ]
            )
            corrected = _actions_payload(_creates_with_acceptance())
            llm = FakeLLMClient([first, corrected])
            result = await _turn(env, llm, run_id)
            tasks = await _db_tasks(env, run_id)
            messages = await _db_messages(env, run_id)
            assert result == _yolo_result(
                [
                    LLMResponse(text=first, provider="fake", model="fake-1"),
                    LLMResponse(text=corrected, provider="fake", model="fake-1"),
                ],
                applied=(
                    AppliedAction(2, "note", str(messages[0]["id"])),
                    *tuple(
                        AppliedAction(3 + i, "create_task", task["id"])
                        for i, task in enumerate(tasks)
                    ),
                ),
                rejected=(
                    RejectedAction(0, "create_task", _ACCEPTANCE_REQUIRED),
                    RejectedAction(1, "create_task", "host out of scope (out_of_scope)"),
                ),
            )
            assert (
                llm.calls[1].messages[-1].content,
                [(t["title"], t["host"]) for t in tasks],
            ) == (
                _correction_message(
                    [
                        ("create_task", _ACCEPTANCE_REQUIRED),
                        ("create_task", "host out of scope (out_of_scope)"),
                    ],
                    ["note"],
                ),
                [(f"task {n}", host) for n, host in enumerate(_CORRECTION_HOSTS)],
            )
        finally:
            await env.close()


# ── relaunch_task: return a blocked task to proposed and dispatch it again ────

_RELAUNCH_LIMIT_REASON = (
    "relaunch limit reached (2 per task): close this task with close_task "
    "or create a different one instead"
)


async def _seed_blocked(env: _Env, run_id: str, *, state: dict | None = None, title: str = "blocked"):
    """A task of *run_id* in ``blocked`` with an ``agent_state`` checkpoint."""
    task = (
        await env.pwnagent.create_task(
            run_id, title=title, role="api-audit", host="api.example.com", created_by="person-1"
        )
    ).item
    task = (await env.pwnagent.patch_task(task["id"], status="in_progress")).item
    task = (
        await env.pwnagent.patch_task(
            task["id"],
            status="blocked",
            agent_state=state if state is not None else {"history": [], "steps": 4, "pending": None},
        )
    ).item
    return task


class TestRelaunchTaskAction:
    @pytest.mark.asyncio
    async def test_relaunch_keeps_agent_state_and_leaves_the_task_running(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            blocked = await _seed_blocked(env, run_id)
            llm, reply = _llm_for(
                [
                    {
                        "action": "relaunch_task",
                        "task_id": blocked["id"][:8],
                        "reason": "the host is back in scope",
                    }
                ]
            )
            result = await _turn(env, llm, run_id)
            stored = (await _db_tasks(env, run_id))[0]
            assert result == _expected_result(
                reply,
                applied=(AppliedAction(0, "relaunch_task", blocked["id"]),),
                dispatched=(blocked["id"],),
            )
            assert (
                stored["status"],
                stored["agent_state"],
                stored["summary"],
            ) == ("in_progress", {"history": [], "steps": 4, "pending": None}, None)
            assert await _rejection_details(env, run_id) == [
                f"orchestrator_relaunched: {blocked['id']}: the host is back in scope"
            ]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_read_failure_on_the_event_log_rejects_and_changes_nothing(
        self, tmp_path, monkeypatch
    ):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            blocked = await _seed_blocked(env, run_id)

            async def broken_list_events(*args, **kwargs):
                raise RuntimeError("event log unavailable")

            monkeypatch.setattr(env.hunt, "list_events", broken_list_events)
            llm, reply = _llm_for(
                [
                    {
                        "action": "relaunch_task",
                        "task_id": blocked["id"],
                        "reason": "transient failure",
                    }
                ]
            )
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(
                    RejectedAction(
                        0,
                        "relaunch_task",
                        "could not check the relaunch limit; try again later",
                    ),
                ),
                failed=True,
                error="all actions rejected",
            )
            stored = (await _db_tasks(env, run_id))[0]
            assert (stored["status"], stored["agent_state"]) == (
                "blocked",
                {"history": [], "steps": 4, "pending": None},
            )
            monkeypatch.undo()
            assert await _rejection_details(env, run_id) == [
                "orchestrator_rejected: relaunch_task: "
                "could not check the relaunch limit; try again later"
            ]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_a_refused_dispatch_after_redispatch_still_counts(
        self, tmp_path, monkeypatch
    ):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            blocked = await _seed_blocked(env, run_id)
            # The task's host is excluded from the scope: the dispatch half
            # refuses it right after redispatch_task made the task proposed.
            # The attempt already counts because the task left blocked.
            excluded = ScopeConfig(
                {"in_scope": ["*.example.com"], "out_of_scope": ["api.example.com"], "enabled": True}
            )
            deps = replace(env.deps, get_scope=lambda: excluded)
            llm, reply = _llm_for(
                [
                    {
                        "action": "relaunch_task",
                        "task_id": blocked["id"],
                        "reason": "transient failure",
                    }
                ]
            )
            result = await run_orchestrator_turn(
                deps, llm, run_id=run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
            )
            stored = (await _db_tasks(env, run_id))[0]
            assert result == _expected_result(
                reply,
                rejected=(
                    RejectedAction(
                        0, "relaunch_task", "host out of scope (out_of_scope)"
                    ),
                ),
                failed=True,
                error="all actions rejected",
            )
            assert stored["status"] == "proposed"
            assert await _rejection_details(env, run_id) == [
                f"orchestrator_relaunched: {blocked['id']}: transient failure",
                "orchestrator_rejected: relaunch_task: host out of scope (out_of_scope)",
            ]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_third_relaunch_is_rejected_and_the_task_stays_blocked(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            blocked = await _seed_blocked(env, run_id)
            action = {
                "action": "relaunch_task",
                "task_id": blocked["id"],
                "reason": "still transient",
            }
            # Two relaunches already recorded for this task (the event the
            # action writes after dispatching): the third is refused by the
            # cap before any write.
            for _ in range(2):
                await env.pwnagent.log_rejected_action(
                    run_id, detail=f"orchestrator_relaunched: {blocked['id']}: earlier"
                )
            llm, reply = _llm_for([action])
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(
                    RejectedAction(0, "relaunch_task", _RELAUNCH_LIMIT_REASON),
                ),
                failed=True,
                error="all actions rejected",
            )
            stored = (await _db_tasks(env, run_id))[0]
            assert (stored["status"], stored["agent_state"]) == (
                "blocked",
                {"history": [], "steps": 4, "pending": None},
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_a_persons_relaunch_does_not_count_against_the_cap(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            blocked = await _seed_blocked(env, run_id)
            # A person relaunch is the board route: it writes no relaunch
            # event of the kind the cap counts, so the orchestrator still has
            # its own 2 for this task. The task is blocked again before the
            # orchestrator sees it (it was in progress and blocked once more).
            await env.pwnagent.redispatch_task(blocked["id"])
            await env.pwnagent.patch_task(blocked["id"], status="in_progress")
            await env.pwnagent.patch_task(blocked["id"], status="blocked")
            assert await _rejection_details(env, run_id) == []
            llm, reply = _llm_for(
                [
                    {
                        "action": "relaunch_task",
                        "task_id": blocked["id"],
                        "reason": "transient failure",
                    }
                ]
            )
            result = await _turn(env, llm, run_id)
            stored = (await _db_tasks(env, run_id))[0]
            assert result == _expected_result(
                reply,
                applied=(AppliedAction(0, "relaunch_task", blocked["id"]),),
                dispatched=(blocked["id"],),
            )
            assert stored["status"] == "in_progress"
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_unknown_task_is_rejected(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            llm, reply = _llm_for(
                [
                    {
                        "action": "relaunch_task",
                        "task_id": "deadbeef",
                        "reason": "transient failure",
                    }
                ]
            )
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(RejectedAction(0, "relaunch_task", "unknown task"),),
                failed=True,
                error="all actions rejected",
            )
            assert await _db_tasks(env, run_id) == []
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_task_of_another_run_is_rejected(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            other_run = await env.make_run()
            other = await _seed_blocked(env, other_run)
            llm, reply = _llm_for(
                [
                    {
                        "action": "relaunch_task",
                        "task_id": other["id"],
                        "reason": "transient failure",
                    }
                ]
            )
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(RejectedAction(0, "relaunch_task", "unknown task"),),
                failed=True,
                error="all actions rejected",
            )
            assert [(t["id"], t["status"]) for t in await _db_tasks(env, other_run)] == [
                (other["id"], "blocked")
            ]
        finally:
            await env.close()

    @pytest.mark.parametrize("status", ["proposed", "in_progress", "awaiting_human", "done"])
    @pytest.mark.asyncio
    async def test_non_blocked_task_is_rejected_and_unchanged(self, tmp_path, status):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            seeded = await _seed_task(env, run_id, status=status)
            llm, reply = _llm_for(
                [
                    {
                        "action": "relaunch_task",
                        "task_id": seeded["id"],
                        "reason": "transient failure",
                    }
                ]
            )
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(RejectedAction(0, "relaunch_task", "task is not blocked"),),
                failed=True,
                error="all actions rejected",
            )
            assert (await _db_tasks(env, run_id))[0]["status"] == status
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_missing_reason_is_rejected(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            blocked = await _seed_blocked(env, run_id)
            llm, reply = _llm_for([{"action": "relaunch_task", "task_id": blocked["id"]}])
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(
                    RejectedAction(0, "relaunch_task", "invalid action: reason is required"),
                ),
                failed=True,
                error="all actions rejected",
            )
            assert (await _db_tasks(env, run_id))[0]["status"] == "blocked"
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_reason_over_two_kilobytes_is_rejected(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            blocked = await _seed_blocked(env, run_id)
            llm, reply = _llm_for(
                [
                    {
                        "action": "relaunch_task",
                        "task_id": blocked["id"],
                        "reason": "r" * (2 * 1024 + 1),
                    }
                ]
            )
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(RejectedAction(0, "relaunch_task", "field too large: reason"),),
                failed=True,
                error="all actions rejected",
            )
            assert (await _db_tasks(env, run_id))[0]["status"] == "blocked"
        finally:
            await env.close()


class TestSuggestStopRefusedWhenNobodyAnswers:
    """In ``ask_me``/``yolo`` every ``suggest_stop`` (the first one too, whose
    marker already promises a person) is refused with nothing written: no
    marker, no question, no brake."""

    @pytest.mark.parametrize("mode", ["yolo", "ask_me"])
    @pytest.mark.asyncio
    async def test_suggestion_in_a_supervised_run_posts_nothing(self, tmp_path, mode):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run(run_mode=mode)
            reply = _actions_payload([{"action": "suggest_stop", "reason": "nothing left"}])
            # Each turn spends two replies: the suggestion and the correction
            # call both get the same refused action (the correction never
            # changes the verdict).
            results = []
            for _ in range(2):
                llm = FakeLLMClient([reply, reply])
                results.append(await _turn(env, llm, run_id))
            messages = await _db_messages(env, run_id)
            expected_turn = (
                (),
                (
                    RejectedAction(
                        0,
                        "suggest_stop",
                        "nobody will answer; close with `finish_run` if nothing is pending, "
                        "otherwise create, relaunch or close tasks",
                    ),
                    RejectedAction(
                        1,
                        "suggest_stop",
                        "nobody will answer; close with `finish_run` if nothing is pending, "
                        "otherwise create, relaunch or close tasks",
                    ),
                ),
                True,
                "all actions rejected",
            )
            assert [
                (r.applied, r.rejected, r.failed, r.error) for r in results
            ] == [expected_turn] * 2
            assert messages == []
            status = await brake_status(env.hunt_engine, run_id, PwnAgentConfig())
            assert (status.engaged, status.question_id) == (False, None)
        finally:
            await env.close()

    @pytest.mark.parametrize("mode", ["supervised", None])
    @pytest.mark.asyncio
    async def test_supervised_and_null_mode_still_brake(self, tmp_path, mode):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run(run_mode=mode)
            first = _actions_payload([{"action": "suggest_stop", "reason": "first reason"}])
            second = _actions_payload([{"action": "suggest_stop", "reason": "second reason"}])
            llm = FakeLLMClient([first, second])
            await _turn(env, llm, run_id)
            result = await _turn(env, llm, run_id)
            messages = await _db_messages(env, run_id)
            questions = [m for m in messages if m["kind"] == "question"]
            assert result.applied == (AppliedAction(0, "suggest_stop", str(questions[0]["id"])),)
            assert (questions[0]["payload"], questions[0]["body"]) == (
                {"brake": "suggest_stop"},
                "Brake: the orchestrator suggested stopping this run twice in a row "
                'with no other action in between. First suggestion: "first reason". '
                'Second suggestion: "second reason". '
                "Reply to this question to continue the run.",
            )
            status = await brake_status(env.hunt_engine, run_id, PwnAgentConfig())
            assert (status.engaged, status.question_id) == (True, questions[0]["id"])
        finally:
            await env.close()


# ── F11 class cap in create_task ─────────────────────────────────────────────

#: Titles that classify as ``access_control`` (IDOR) and ``injection`` (SQLi).
_CAP_IDOR_TITLE = "IDOR on /api/orders/{i} of another user"
_CAP_SQLI_TITLE = "SQL injection in /api/search?q={i}"


async def _seed_cap_tasks(env: _Env, run_id: str, *, idor: int, sqli: int) -> None:
    """Seed closed tasks whose titles classify as IDOR and SQLi."""
    index = 0
    for title, count in ((_CAP_IDOR_TITLE, idor), (_CAP_SQLI_TITLE, sqli)):
        for _ in range(count):
            created = await env.pwnagent.create_task(
                run_id,
                title=title.format(i=index),
                role="api-audit",
                created_by="agent:orchestrator",
                host="api.example.com",
            )
            await env.pwnagent.patch_task(created.item["id"], status="in_progress")
            await env.pwnagent.patch_task(created.item["id"], status="done")
            index += 1


def _cap_refusal_text(*, tasks: int, class_tasks: int, untested: list[str]) -> str:
    return (
        f"class cap: {class_tasks} of {tasks} tasks already test access_control "
        "(adding one more would pass 40 %). "
        f"Create a task of another class first (untested: {', '.join(untested)}), "
        "or pass a non-empty focus_reason to create this task anyway."
    )


class TestClassCapCreateTask:
    @pytest.mark.asyncio
    async def test_refused_past_the_cap_with_the_exact_text(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            # 10 IDOR + 14 SQLi = 24 counted tasks; one more IDOR would be
            # 11/25 = 0.44 > 0.40.
            await _seed_cap_tasks(env, run_id, idor=10, sqli=14)
            llm, reply = _llm_for(
                [
                    {
                        "action": "create_task",
                        "acceptance": _ACC,
                        "role": "web-vulns",
                        "title": "IDOR on /api/orders/99 of another user",
                        "host": "api.example.com",
                    }
                ]
            )
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(
                    RejectedAction(
                        0,
                        "create_task",
                        _cap_refusal_text(
                            tasks=24,
                            class_tasks=10,
                            untested=[
                                "misconfiguration",
                                "xss",
                                "authentication",
                                "ssrf",
                                "file_handling",
                                "business_logic",
                                "information_disclosure",
                            ],
                        ),
                    ),
                ),
                failed=True,
                error="all actions rejected",
            )
            assert len(await _db_tasks(env, run_id)) == 24
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_at_40_percent_the_task_is_created(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            # 9 IDOR + 15 SQLi = 24; one more IDOR is 10/25 = 0.40 exactly.
            await _seed_cap_tasks(env, run_id, idor=9, sqli=15)
            llm, reply = _llm_for(
                [
                    {
                        "action": "create_task",
                        "acceptance": _ACC,
                        "role": "web-vulns",
                        "title": "IDOR on /api/orders/99 of another user",
                        "host": "api.example.com",
                    }
                ]
            )
            result = await _turn(env, llm, run_id)
            tasks = await _db_tasks(env, run_id)
            assert result == _expected_result(
                reply, applied=(AppliedAction(0, "create_task", tasks[-1]["id"]),)
            )
            assert (len(tasks), tasks[-1]["title"]) == (
                25,
                "IDOR on /api/orders/99 of another user",
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_focus_reason_accepts_the_task_and_posts_the_exact_note(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            await _seed_cap_tasks(env, run_id, idor=10, sqli=14)
            llm, reply = _llm_for(
                [
                    {
                        "action": "create_task",
                        "acceptance": _ACC,
                        "role": "web-vulns",
                        "title": "IDOR on /api/orders/99 of another user",
                        "host": "api.example.com",
                        "focus_reason": "the person asked to focus on IDOR",
                    }
                ]
            )
            result = await _turn(env, llm, run_id)
            tasks = await _db_tasks(env, run_id)
            messages = await _db_messages(env, run_id)
            assert result == _expected_result(
                reply, applied=(AppliedAction(0, "create_task", tasks[-1]["id"]),)
            )
            assert (len(tasks), tasks[-1]["status"]) == (25, "proposed")
            assert [(m["author"], m["author_kind"], m["kind"], m["body"]) for m in messages] == [
                (
                    "orchestrator",
                    "agent",
                    "text",
                    "class cap override: the person asked to focus on IDOR",
                )
            ]
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_empty_or_too_long_focus_reason_is_rejected(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            await _seed_cap_tasks(env, run_id, idor=10, sqli=14)
            llm, reply = _llm_for(
                [
                    {
                        "action": "create_task",
                        "acceptance": _ACC,
                        "role": "web-vulns",
                        "title": "IDOR on /api/orders/98 of another user",
                        "host": "api.example.com",
                        "focus_reason": "   ",
                    },
                    {
                        "action": "create_task",
                        "acceptance": _ACC,
                        "role": "web-vulns",
                        "title": "IDOR on /api/orders/99 of another user",
                        "host": "api.example.com",
                        "focus_reason": "r" * 501,
                    },
                ]
            )
            result = await _turn(env, llm, run_id)
            assert result == _expected_result(
                reply,
                rejected=(
                    RejectedAction(
                        0,
                        "create_task",
                        "invalid action: focus_reason must not be empty",
                    ),
                    RejectedAction(1, "create_task", "field too large: focus_reason"),
                ),
                failed=True,
                error="all actions rejected",
            )
            assert len(await _db_tasks(env, run_id)) == 24
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_second_task_in_the_same_turn_sees_the_first(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            # 9 IDOR + 15 SQLi = 24; the first create (IDOR) makes 10/25 and
            # applies; the second IDOR would be 11/26 = 0.423 > 0.40.
            await _seed_cap_tasks(env, run_id, idor=9, sqli=15)
            llm, reply = _llm_for(
                [
                    {
                        "action": "create_task",
                        "acceptance": _ACC,
                        "role": "web-vulns",
                        "title": "IDOR on /api/orders/98 of another user",
                        "host": "api.example.com",
                    },
                    {
                        "action": "create_task",
                        "acceptance": _ACC,
                        "role": "api-audit",
                        "title": "IDOR on /api/orders/99 of another user",
                        "host": "api.example.com",
                    },
                ]
            )
            result = await _turn(env, llm, run_id)
            tasks = await _db_tasks(env, run_id)
            assert result == _expected_result(
                reply,
                applied=(AppliedAction(0, "create_task", tasks[-1]["id"]),),
                rejected=(
                    RejectedAction(
                        1,
                        "create_task",
                        _cap_refusal_text(
                            tasks=25,
                            class_tasks=10,
                            untested=[
                                "misconfiguration",
                                "xss",
                                "authentication",
                                "ssrf",
                                "file_handling",
                                "business_logic",
                                "information_disclosure",
                            ],
                        ),
                    ),
                ),
            )
            assert (len(tasks), tasks[-1]["title"]) == (
                25,
                "IDOR on /api/orders/98 of another user",
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_candidate_bound_task_is_exempt(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            await _seed_cap_tasks(env, run_id, idor=10, sqli=14)
            candidate = await _seed_candidate(env, run_id)
            llm, reply = _llm_for(
                [
                    {
                        "action": "create_task",
                        "acceptance": _ACC,
                        "role": "web-vulns",
                        "title": "IDOR on /api/orders/99 of another user",
                        "host": "api.example.com",
                        "candidate_id": candidate["id"],
                    }
                ]
            )
            result = await _turn(env, llm, run_id)
            tasks = await _db_tasks(env, run_id)
            assert result == _expected_result(
                reply, applied=(AppliedAction(0, "create_task", tasks[-1]["id"]),)
            )
            assert (len(tasks), tasks[-1]["candidate_id"]) == (25, str(candidate["id"]))
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_non_testing_role_passes_past_the_cap(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            await env.agents_store.create_agent(
                "pentest-report", name="Report", description="reports", enabled=True, version=1
            )
            run_id = await env.make_run()
            await _seed_cap_tasks(env, run_id, idor=10, sqli=14)
            llm, reply = _llm_for(
                [
                    {
                        "action": "create_task",
                        "acceptance": _ACC,
                        "role": "pentest-report",
                        "title": "IDOR report of another user",
                        "host": "api.example.com",
                    }
                ]
            )
            result = await _turn(env, llm, run_id)
            tasks = await _db_tasks(env, run_id)
            assert result == _expected_result(
                reply, applied=(AppliedAction(0, "create_task", tasks[-1]["id"]),)
            )
            assert (len(tasks), tasks[-1]["role"]) == (25, "pentest-report")
        finally:
            await env.close()
