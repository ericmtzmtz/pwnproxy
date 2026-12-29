"""Contract tests for :mod:`pwnproxy.services.pwnagent.orchestrator` (D5).

Real temporary SQLite databases and real services (the same arrangement as
``tests/pwnagent/test_service.py``: one ``hunt.db`` shared by hunt and
pwnagent, one ``agents.db`` for the role catalog), with the LLM replaced by
:class:`~pwnproxy.ai.llm.testing.FakeLLMClient`. No test calls a real LLM
or the network.
"""

from __future__ import annotations

import json

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.ai.llm.models import LLMResponse
from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.orchestrator import (
    DIGEST_MAX_BYTES,
    DigestInputs,
    OrchestratorDeps,
    build_digest,
    collect_digest_inputs,
    run_orchestrator_turn,
)
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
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
        self.deps = OrchestratorDeps(pwnagent=pwnagent, hunt=hunt, agents=agents_store, scope=SCOPE)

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
                env.deps, run_id=run_id, trigger="human_message", trigger_ref="9999"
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
                ["budget", "candidates", "messages", "pending_approvals", "run", "scope", "tasks", "trigger"],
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
            inputs = await collect_digest_inputs(env.deps, run_id=run_id, trigger="manual", trigger_ref=None)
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
                env.deps, run_id=run_id, trigger="human_message", trigger_ref=str(message["id"])
            )
            task = (
                await env.pwnagent.create_task(
                    run_id, title="audit login", role="api-audit", created_by="agent:orchestrator"
                )
            ).item
            await env.pwnagent.patch_task(task["id"], status="in_progress", summary="found a thing")
            by_task = await collect_digest_inputs(
                env.deps, run_id=run_id, trigger="task_result", trigger_ref=task["id"]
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
                env.deps, run_id=run_id, trigger="approval_decided", trigger_ref=str(approval["id"])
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
            inputs = await collect_digest_inputs(env.deps, run_id=run_id, trigger="manual", trigger_ref=None)
            parsed = _digest_of(env, build_digest(inputs))
            assert (parsed["messages"], sorted(parsed.keys())) == (
                [{"author": "person-1", "kind": "text", "body": body}],
                ["budget", "candidates", "messages", "pending_approvals", "run", "scope", "tasks", "trigger"],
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
            200,
            86,
            [f"{i:08d}" for i in range(86, 90)] + open_ids,
            [],
        )


class TestPromptAndCallShape:
    @pytest.mark.asyncio
    async def test_system_prompt_sections_catalog_and_request_shape(self, tmp_path):
        env = await _make_env(tmp_path)
        try:
            run_id = await env.make_run()
            reply = _actions_payload([])
            llm = FakeLLMClient([reply])
            result = await run_orchestrator_turn(env.deps, llm, run_id=run_id, trigger="kickoff", trigger_ref=None)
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
                (True, 8192, 120, None),
                [{"workflow": "pwnagent", "operation": "orchestrator_turn", "agent": "orchestrator"}],
                {"id": run_id, "status": "running", "started_at": digest["run"]["started_at"]},
                "user",
            )
        finally:
            await env.close()
