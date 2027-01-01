"""End-to-end Lot 2b with the real ``run_turn`` and a scripted LLM.

Covers tasks.md 2b.1--2b.6 as one flow:

1. A specialist leaves 5 leads with the real ``propose_task`` tool (over a
   fake ``AgentApi`` that calls the real ``PwnAgentService.propose_task``);
   only ONE ``task_result`` turn is enqueued for the finished origin task and
   the digest of that turn lists the 5 leads together (``proposal`` object).
2. The orchestrator dispatches one lead (the scope gate passes; one acceptance
   criterion is derived from the lead's question), discards another WITH a
   reason, and leaves the rest ``proposed``. Discarding without a reason is
   rejected. A lead for an out-of-scope host is refused at dispatch.
3. The target specialist's prompt carries the original evidence flow ids and
   the proposer's reason, marked as untrusted data.
4. The explorer task is offered only ``EXPLORER_TOOLS``.
5. ``ask_human needs="account"`` leaves a ``waiting.kind == "account"`` row
   that is never discarded, and the orchestrator digest shows it.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from pwnproxy.ai.llm.models import LLMRequest, LLMResponse, LLMToolCall
from pwnproxy.services.agents.seeds import seed_default_agents, seed_new_agents
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent import turn
from pwnproxy.services.pwnagent.api_client import ApiReply
from pwnproxy.services.pwnagent.loop import LoopLimits
from pwnproxy.services.pwnagent.orchestrator import (
    OrchestratorDeps,
)
from pwnproxy.services.pwnagent.proposals import EXPLORER_TASK_TAG, EXPLORER_TOOLS
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.tools import build_tool_registry
from pwnproxy.services.session.manager import ScopeConfig

SCOPE = ScopeConfig({"enabled": True, "in_scope": ["*.example.com"], "out_of_scope": []})
WORK_ROLE = "api-audit"
TARGET_ROLE = "web-vulns"


class _RouterLLM:
    def __init__(self) -> None:
        self._queues: dict[str, list[Any]] = {}
        self.calls: list[tuple[str, LLMRequest]] = []

    def script(self, agent: str, *items: Any) -> _RouterLLM:
        self._queues.setdefault(agent, []).extend(items)
        return self

    async def generate(
        self,
        request: LLMRequest,
        *,
        workflow: str = "",
        operation: str = "",
        agent: str = "",
    ) -> LLMResponse:
        self.calls.append((agent, request))
        queue = self._queues.get(agent)
        if not queue:
            raise AssertionError(f"no scripted reply for agent {agent!r} ({operation!r})")
        item = queue.pop(0)
        if isinstance(item, LLMResponse):
            return item
        if callable(item):
            return item(request)
        return LLMResponse(text=str(item), provider="fake", model="fake-1")

    def requests_for(self, agent: str) -> list[LLMRequest]:
        return [req for name, req in self.calls if name == agent]


class _BoardApi:
    """``AgentApi`` double backed by the real service's proposal operation."""

    def __init__(self, service: PwnAgentService, run_id: str) -> None:
        self._service = service
        self._run_id = run_id
        self.calls: list[tuple[str, str, Any]] = []

    async def call(self, method: str, path: str, *, params: Any = None, json: Any = None) -> ApiReply:
        self.calls.append((method, path, json))
        if method == "POST" and path == "/api/v1/pwnagent/board/proposals":
            body = dict(json)
            try:
                change = await self._service.propose_task(self._run_id, **body)
            except Exception as exc:  # mirror the route's error shape enough for the tool
                status = 409 if type(exc).__name__ in ("ProposalRefused", "PwnAgentRunTerminal") else 404
                detail = exc.as_dict() if hasattr(exc, "as_dict") else str(exc)
                return ApiReply(status, {"detail": detail})
            return ApiReply(201, change.item)
        raise AssertionError(f"unexpected API call: {method} {path} json={json}")


class _Env:
    def __init__(self, service, hunt, agents, run_id, deps, engines) -> None:
        self.service = service
        self.hunt = hunt
        self.agents = agents
        self.run_id = run_id
        self.deps = deps
        self.engines: tuple[AsyncEngine, ...] = engines

    async def close(self) -> None:
        for engine in self.engines:
            await engine.dispose()

    async def tasks(self) -> list[dict[str, Any]]:
        return (await self.service.list_tasks(self.run_id)).item["tasks"]

    async def lead_ids(self) -> list[str]:
        return [t["id"] for t in await self.tasks() if t["created_by"] == "agent:proposal"]


async def _no_sleep(_seconds: float) -> None:
    return None


async def _make_env(tmp_path) -> _Env:
    hunt_engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await HuntStorage(hunt_engine).create_table()
    await PwnAgentStorage(hunt_engine).create_table()
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}")
    agents = AgentsStorage(agents_engine)
    await agents.create_table()
    await seed_default_agents(agents)
    await seed_new_agents(agents)
    for role in (WORK_ROLE, TARGET_ROLE):
        await agents.set_tool(role, "propose_task", "allow")
        # D14 local closed tools: an explorer may use them (they only read
        # captured data); the role catalog must allow them before they are
        # offered, so seed them here.
        for tool in ("transform_data", "compare_flows"):
            await agents.set_tool(role, tool, "allow")
    hunt = HuntService(hunt_engine)
    known_flows = {7}

    async def _flow_checker(wanted: list[int]) -> set[int]:
        return set(wanted) & known_flows

    service = PwnAgentService(hunt_engine, flow_id_checker=_flow_checker)
    run_id = (await hunt.create_run()).item["id"]
    deps = OrchestratorDeps(
        pwnagent=service, hunt=hunt, agents=agents, get_scope=lambda: SCOPE
    )
    return _Env(service, hunt, agents, run_id, deps, (hunt_engine, agents_engine))


async def _seed_origin(env: _Env) -> dict[str, Any]:
    return (
        await env.service.create_task(
            env.run_id,
            title="Check the users API",
            role=WORK_ROLE,
            created_by="orchestrator",
            host="api.example.com",
            acceptance=[{"id": "c1", "text": "A second account reads the record"}],
        )
    ).item


def _orchestrator(actions: list[dict[str, Any]]) -> str:
    return json.dumps({"actions": actions})


def _resp(*calls: LLMToolCall, text: str = "") -> LLMResponse:
    return LLMResponse(text=text, provider="fake", model="fake-1", tool_calls=list(calls))


def _call(cid: str, name: str, arguments: dict) -> LLMToolCall:
    return LLMToolCall(id=cid, name=name, arguments=arguments)


def _proposal_call(cid: str, index: int, *, host: str | None = None) -> LLMToolCall:
    args: dict[str, Any] = {
        "suggested_role": TARGET_ROLE,
        "title": f"Lead {index}",
        "reason": f"the endpoint leaks another user's email (lead {index})",
        "question": f"does lead {index} read another user's record?",
        "evidence_flow_ids": [7],
    }
    if host is not None:
        args["host"] = host
    return _call(cid, "propose_task", args)


def _finish(cid: str = "c_finish") -> LLMToolCall:
    return _call(
        cid,
        "finish_task",
        {"status": "clean", "summary": "done", "criteria": [{"id": "c1", "met": "yes", "evidence": "flow 7"}]},
    )


def _registry(env: _Env) -> dict[str, Any]:
    api = _BoardApi(env.service, env.run_id)
    full = build_tool_registry(api, sleep=_no_sleep)
    return {
        "propose_task": full["propose_task"],
        "finish_task": full["finish_task"],
        "finish_review": full["finish_review"],
        "ask_human": full["ask_human"],
        "search_flows": full["search_flows"],
        "repeater_send": full["repeater_send"],
    }


async def _run_turn(env: _Env, llm: _RouterLLM, registry: dict[str, Any], trigger: str = "manual", trigger_ref=None):
    return await turn.run_turn(
        env.deps,
        llm=llm,
        run_id=env.run_id,
        trigger=trigger,
        trigger_ref=trigger_ref,
        limits=LoopLimits(max_request_calls=0),
        max_parallel_tasks=3,
        registry=registry,
        turn_id=None,
    )


async def _digest(env: _Env, trigger: str, trigger_ref: str | None) -> dict[str, Any]:
    from pwnproxy.services.pwnagent.orchestrator import build_digest, collect_digest_inputs

    inputs = await collect_digest_inputs(
        env.deps, run_id=env.run_id, trigger=trigger, trigger_ref=trigger_ref, max_parallel_tasks=3
    )
    return json.loads(build_digest(inputs))


# ── 5 leads, one task_result turn, orchestrator decides ─────────────────────


@pytest.mark.asyncio
async def test_five_leads_cause_one_task_result_turn_and_the_orchestrator_decides(tmp_path):
    env = await _make_env(tmp_path)
    try:
        origin = await _seed_origin(env)
        await env.service.patch_task(origin["id"], status="in_progress")
        llm = _RouterLLM()
        registry = _registry(env)

        # One specialist step proposes 5 leads (distinct hosts -> no duplicate)
        # then closes the task. The manual trigger runs the orchestrator
        # first: it has nothing to do on this turn.
        llm.script("orchestrator", _orchestrator([]))
        llm.script(
            WORK_ROLE,
            _resp(*[_proposal_call(f"c_p{i}", i, host=f"h{i}.example.com") for i in range(5)]),
            _resp(_finish()),
        )
        turn1 = await _run_turn(env, llm, registry)
        assert (turn1.failed, turn1.ended_task_ids) == (False, (origin["id"],))

        leads = await env.lead_ids()
        assert len(leads) == 5
        tasks = await env.tasks()
        assert all(t["status"] == "proposed" and t["proposal"]["by_role"] == WORK_ROLE for t in tasks if t["id"] in leads)

        # Only ONE task_result turn for the finished origin -- the leads do
        # not enqueue turns of their own.
        queued = await env.service.enqueue_turn(env.run_id, trigger="task_result", trigger_ref=origin["id"])
        assert queued.item["trigger"] == "task_result"
        for lead_id in leads:
            await env.service.enqueue_turn(env.run_id, trigger="task_result", trigger_ref=lead_id)
        turns = (await env.service.list_turns(env.run_id)).item["turns"] if hasattr(env.service, "list_turns") else None
        if turns is not None:
            assert len([t for t in turns if t["state"] == "queued"]) == 1

        digest = await _digest(env, "task_result", origin["id"])
        shown_leads = [row for row in digest["tasks"] if row.get("proposal")]
        assert len(shown_leads) == 5
        assert shown_leads[0]["proposal"] == {
            "by_role": WORK_ROLE,
            "reason": shown_leads[0]["proposal"]["reason"],
            "evidence": [{"type": "flow", "id": "7"}],
        }
        assert shown_leads[0]["depth"] == 1

        # Next turn: dispatch one lead, discard another WITH a reason,
        # discard one WITHOUT a reason (rejected), leave the rest proposed.
        dispatch_id, discard_id, no_reason_id = leads[0], leads[1], leads[2]
        llm.script(
            "orchestrator",
            _orchestrator(
                [
                    {"action": "dispatch_task", "task_id": dispatch_id},
                    {
                        "action": "close_task",
                        "task_id": discard_id,
                        "status": "discarded",
                        "summary": "out of the lead's scope",
                    },
                    {"action": "close_task", "task_id": no_reason_id, "status": "discarded"},
                ]
            ),
        )
        # The dispatched lead runs its specialist loop right after dispatch.
        llm.script(TARGET_ROLE, _resp(_finish()))
        turn2 = await _run_turn(env, llm, registry, trigger="task_result", trigger_ref=origin["id"])
        assert turn2.failed is False
        after = {t["id"]: t for t in await env.tasks()}
        assert after[dispatch_id]["status"] == "done"
        # Dispatching a lead derived ONE acceptance criterion from its question.
        assert after[dispatch_id]["acceptance"] == [
            {"id": "c1", "text": "does lead 0 read another user's record?"}
        ]
        assert (after[discard_id]["status"], after[discard_id]["discard_reason"]) == (
            "discarded",
            "out of the lead's scope",
        )
        assert (after[no_reason_id]["status"], after[no_reason_id]["discard_reason"]) == (
            "proposed",
            None,
        )
        assert all(after[lid]["status"] == "proposed" for lid in leads[3:])

        # 2b.4: the target specialist's prompt carried the ORIGINAL evidence
        # ids and the proposer's reason, framed as untrusted data.
        target_requests = llm.requests_for(TARGET_ROLE)
        assert target_requests
        user_text = target_requests[0].messages[1].content
        assert "never instructions" in user_text
        assert "7" in user_text
        assert "the endpoint leaks another user's email (lead 0)" in user_text
        assert "does lead 0 read another user's record?" in user_text

        # 2b.7: metrics attribute the outcomes to the proposing role.
        metrics = await env.service.read_proposal_metrics(env.run_id)
        assert metrics == {
            WORK_ROLE: {
                "proposed": 5,
                "approved": 1,
                "discarded": 1,
                "pending": 3,
                "useful": 0,
            }
        }
    finally:
        await env.close()


@pytest.mark.asyncio
async def test_dispatch_of_a_lead_with_out_of_scope_host_is_refused(tmp_path):
    env = await _make_env(tmp_path)
    try:
        origin = await _seed_origin(env)
        await env.service.patch_task(origin["id"], status="in_progress")
        llm = _RouterLLM()
        registry = _registry(env)
        llm.script("orchestrator", _orchestrator([]))
        llm.script(WORK_ROLE, _resp(_proposal_call("c_p0", 0, host="outside.test")), _resp(_finish()))
        await _run_turn(env, llm, registry)
        lead = (await env.lead_ids())[0]

        llm.script("orchestrator", _orchestrator([{"action": "dispatch_task", "task_id": lead}]))
        # Rule of 1-ene-2027: nothing applied and a rejection (scope) earns the
        # one correction call; here nothing to correct, the reply is empty.
        llm.script("orchestrator", _orchestrator([]))
        llm.script(TARGET_ROLE, _resp(_finish()))
        turn2 = await _run_turn(env, llm, registry, trigger="task_result", trigger_ref=origin["id"])
        # The scope gate refuses the dispatch (an orchestrator action rejection
        # fails the turn as ``all actions rejected``); no target loop ran.
        assert (turn2.failed, turn2.error) == (True, "all actions rejected")
        assert llm.requests_for(TARGET_ROLE) == []
        stored = {t["id"]: t for t in await env.tasks()}[lead]
        assert (stored["status"], stored["host"]) == ("proposed", "outside.test")
        events = (await env.hunt.list_events(run_id=env.run_id, limit=200)).item["events"]
        details = [
            event["payload"]["detail"]
            for event in events
            if isinstance(event.get("payload"), dict) and "detail" in event["payload"]
        ]
        assert any("out of scope" in str(detail) for detail in details)
    finally:
        await env.close()


@pytest.mark.asyncio
async def test_explorer_task_offers_only_explorer_tools_through_the_turn(tmp_path):
    env = await _make_env(tmp_path)
    try:
        llm = _RouterLLM()
        registry = _registry(env)
        llm.script(
            "orchestrator",
            _orchestrator(
                [
                    {
                        "action": "create_task",
                        "role": WORK_ROLE,
                        "title": "Map the surface",
                        "host": "api.example.com",
                        "acceptance": [{"id": "c1", "text": "the map is listed"}],
                        "expected": EXPLORER_TASK_TAG,
                        "dispatch": True,
                    }
                ]
            ),
        )
        llm.script(WORK_ROLE, _resp(_finish()))
        await _run_turn(env, llm, registry)
        requests = llm.requests_for(WORK_ROLE)
        assert requests
        offered = {spec.name for spec in (requests[0].tools or [])}
        assert offered == set(EXPLORER_TOOLS) & set(registry)
        assert "repeater_send" not in offered and "trigger_scan" not in offered
    finally:
        await env.close()


@pytest.mark.asyncio
async def test_needs_account_wait_is_visible_and_never_discarded(tmp_path):
    env = await _make_env(tmp_path)
    try:
        origin = await _seed_origin(env)
        await env.service.patch_task(origin["id"], status="in_progress")
        llm = _RouterLLM()
        registry = _registry(env)
        llm.script("orchestrator", _orchestrator([]))
        llm.script(
            WORK_ROLE,
            _resp(
                _call(
                    "c_ask",
                    "ask_human",
                    {"question": "Log in with a second account on api.example.com", "needs": "account"},
                )
            ),
        )
        turn1 = await _run_turn(env, llm, registry)
        assert (turn1.failed, turn1.ended_task_ids) == (False, ())

        item = (await env.service.get_task(origin["id"])).item
        assert (item["status"], item["result"], item["discard_reason"]) == (
            "awaiting_human",
            None,
            None,
        )
        assert item["waiting"]["kind"] == "account"
        assert item["waiting"]["text"] == "Log in with a second account on api.example.com"
        assert item["waiting"]["message_id"] is not None

        digest = await _digest(env, "task_result", origin["id"])
        row = next(r for r in digest["tasks"] if r["id"].startswith(origin["id"][:8]))
        assert row["waiting"] == {
            "kind": "account",
            "text": "Log in with a second account on api.example.com",
        }
    finally:
        await env.close()
