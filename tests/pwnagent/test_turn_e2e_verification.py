"""End-to-end Lot 2 verification turn with the real ``run_turn``.

No hand-made rows: turns of the real ``run_turn`` with a scripted LLM where

1. the orchestrator creates (and dispatches) a work task bound to the run's
   candidate,
2. the specialist calls ``propose_chain_candidate`` through the real tool
   registry, then closes ``candidate`` naming the id that tool returned,
3. the CODE creates the review (``proposed``) and the NEXT turn's review step
   dispatches it (``in_progress``) and the reviewer closes it,
4. the orchestrator confirms the candidate: applied with an ``upheld`` review,
   rejected (with a ``hunt_events`` row and the candidate unchanged) when the
   review ``refuted`` it.

The LLM is a router by the ``agent`` kwarg (``orchestrator`` / ``api-audit`` /
``reviewer``), because ``run_turn`` shares one client across the orchestrator
and every loop. A queue item may be a callable ``(request) -> LLMResponse`` so
the specialist's second step can name the candidate id the first step's tool
result carried.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from pwnproxy.ai.llm.errors import LLMError
from pwnproxy.ai.llm.models import LLMRequest, LLMResponse, LLMToolCall
from pwnproxy.services.agents.seeds import seed_default_agents, seed_new_agents
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent import turn
from pwnproxy.services.pwnagent.api_client import ApiReply
from pwnproxy.services.pwnagent.loop import LoopLimits
from pwnproxy.services.pwnagent.orchestrator import OrchestratorDeps
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.tools import build_tool_registry
from pwnproxy.services.session.manager import ScopeConfig

SCOPE = ScopeConfig({"enabled": True, "in_scope": ["*.example.com"], "out_of_scope": []})
WORK_ROLE = "api-audit"
REVIEWER = "reviewer"
ACCEPTANCE = [{"id": "c1", "text": "a second account reads the record"}]

QueueItem = Any  # str | LLMResponse | Exception | Callable[[LLMRequest], LLMResponse]


class _RouterLLM:
    """Scripted LLM routed by the ``agent`` kwarg (orchestrator/worker/reviewer)."""

    def __init__(self) -> None:
        self._queues: dict[str, list[QueueItem]] = {"orchestrator": [], WORK_ROLE: [], REVIEWER: []}
        self.calls: list[tuple[str, str, LLMRequest]] = []

    def script(self, agent: str, *items: QueueItem) -> _RouterLLM:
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
        self.calls.append((agent, operation, request))
        queue = self._queues.get(agent)
        if not queue:
            raise LLMError(f"no scripted reply for agent {agent!r} (operation {operation!r})")
        item = queue.pop(0)
        if isinstance(item, BaseException):
            raise item
        if isinstance(item, LLMResponse):
            return item
        if callable(item):
            return item(request)
        return LLMResponse(text=str(item), provider="fake", model="fake-1")


class _HuntCandidateApi:
    """``AgentApi`` double: handles the candidate route against the real HuntService."""

    def __init__(self, hunt: HuntService, run_id: str) -> None:
        self._hunt = hunt
        self._run_id = run_id
        self.calls: list[tuple[str, str, Any]] = []

    async def call(self, method: str, path: str, *, params: Any = None, json: Any = None) -> ApiReply:
        self.calls.append((method, path, json))
        if method == "POST" and path == f"/api/v1/hunt/runs/{self._run_id}/candidates":
            candidate = (await self._hunt.create_candidate(self._run_id, **json)).item
            return ApiReply(200, candidate)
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
    # Seed version 2 adds the native reviewer role (design D5).
    await seed_new_agents(agents)
    # api-audit is a default role; the chain tool is not in its default grants.
    await agents.set_tool(WORK_ROLE, "propose_chain_candidate", "allow")
    hunt = HuntService(hunt_engine)
    service = PwnAgentService(hunt_engine)
    run_id = (await hunt.create_run()).item["id"]
    deps = OrchestratorDeps(
        pwnagent=service,
        hunt=hunt,
        agents=agents,
        get_scope=lambda: SCOPE,
    )
    return _Env(service, hunt, agents, run_id, deps, (hunt_engine, agents_engine))


def _orchestrator(actions: list[dict[str, Any]]) -> str:
    return json.dumps({"actions": actions})


def _cand_call(cid: str, shared_key: str = "urlId") -> LLMToolCall:
    return LLMToolCall(
        id=cid,
        name="propose_chain_candidate",
        arguments={
            "shared_key": shared_key,
            "write_endpoint": {"method": "POST", "host": "api.example.com", "route_template": "/w"},
            "read_endpoint": {"method": "GET", "host": "api.example.com", "route_template": "/r"},
            "hypothesis": "account B reads account A's record via the write key",
            "evidence_flow_ids": [7],
        },
    )


def _finish_call(cid: str, *, status: str, summary: str, criteria: list[dict], candidate_id: int | None) -> LLMToolCall:
    args: dict[str, Any] = {"status": status, "summary": summary, "criteria": criteria}
    if candidate_id is not None:
        args["candidate_id"] = candidate_id
    return LLMToolCall(id=cid, name="finish_task", arguments=args)


def _review_call(cid: str, *, verdict: str, reasons: str) -> LLMToolCall:
    return LLMToolCall(id=cid, name="finish_review", arguments={"verdict": verdict, "reasons": reasons})


def _resp(*calls: LLMToolCall, text: str = "") -> LLMResponse:
    return LLMResponse(text=text, provider="fake", model="fake-1", tool_calls=list(calls))


def _tool_result_text(messages: Iterable[Any], call_id: str) -> str:
    for message in messages:
        if message.role == "tool" and getattr(message, "tool_call_id", None) == call_id:
            return str(message.content)
    raise AssertionError(f"no tool message for call {call_id}")


def _tool_payload(messages: Iterable[Any], call_id: str) -> Any:
    """JSON payload inside the ``<tool_output …>`` wrapper of a tool result."""
    raw = _tool_result_text(messages, call_id)
    start = raw.find("\n")
    end = raw.rfind("\n</tool_output>")
    return json.loads(raw[start + 1 : end] if start != -1 and end != -1 else raw)


def _finish_with_proposed_id(request: LLMRequest) -> LLMResponse:
    """The specialist's second step: close ``candidate`` with the id
    ``propose_chain_candidate`` returned in the tool message."""
    returned = _tool_payload(request.messages, "c_prop")
    return _resp(
        _finish_call(
            "c_finish",
            status="candidate",
            summary="account B read account A's record",
            criteria=[{"id": "c1", "met": "yes", "evidence": "flow 7"}],
            candidate_id=returned["id"],
        )
    )


async def _confirm_prerequisites(env: _Env, candidate_id: int) -> None:
    """Make *candidate_id* confirmable: ``testing``, triage verdict, finding.

    The triage verdict comes from the triage role / REST route, not from the
    orchestrator: this stands for that step so the confirm gate is about the
    review, not about these unrelated fields.
    """
    await env.hunt.update_candidate(
        env.run_id, candidate_id, status="testing", outcome_finding_id="F-1"
    )
    await env.hunt.triage_candidate(env.run_id, candidate_id, verdict="will_pay")


async def _register_candidate(env: _Env) -> dict[str, Any]:
    candidate = (
        await env.hunt.create_candidate(
            env.run_id,
            shared_key="urlId",
            write_endpoint={"method": "POST", "host": "api.example.com", "route_template": "/w"},
            read_endpoint={"method": "GET", "host": "api.example.com", "route_template": "/r"},
            hypothesis="h",
            evidence_flow_ids=[7],
        )
    ).item
    await _confirm_prerequisites(env, candidate["id"])
    return (await env.hunt.list_candidates(env.run_id)).item["candidates"][0]


async def _events(env: _Env) -> list[dict[str, Any]]:
    return (await env.hunt.list_events(run_id=env.run_id, limit=500)).item["events"]


def _registry(env: _Env) -> dict[str, Any]:
    api = _HuntCandidateApi(env.hunt, env.run_id)
    full = build_tool_registry(api, sleep=_no_sleep)
    return {
        "propose_chain_candidate": full["propose_chain_candidate"],
        "finish_task": full["finish_task"],
        "finish_review": full["finish_review"],
        "ask_human": full["ask_human"],
    }


async def _run_turn(env: _Env, llm: _RouterLLM, registry: dict[str, Any]) -> turn.TurnRunResult:
    return await turn.run_turn(
        env.deps,
        llm=llm,
        run_id=env.run_id,
        trigger="manual",
        trigger_ref=None,
        limits=LoopLimits(),
        max_parallel_tasks=3,
        registry=registry,
        turn_id=None,
    )


async def _work_and_review(env: _Env) -> tuple[dict[str, Any], dict[str, Any]]:
    tasks = (await env.service.list_tasks(env.run_id)).item["tasks"]
    work = next(t for t in tasks if t["kind"] == "work")
    review = (await env.service.get_task(work["review"]["task_id"])).item
    return work, review


@pytest.mark.asyncio
async def test_upheld_review_leads_to_a_confirmed_candidate(tmp_path):
    env = await _make_env(tmp_path)
    try:
        preexisting = await _register_candidate(env)
        llm = _RouterLLM()
        registry = _registry(env)

        # Turn 1: the orchestrator creates and dispatches the work task; the
        # specialist proposes a new candidate and closes ``candidate`` naming
        # the id that tool returned (the task starts with no candidate_id).
        llm.script(
            "orchestrator",
            _orchestrator(
                [
                    {
                        "action": "create_task",
                        "role": WORK_ROLE,
                        "title": "Check the record read",
                        "host": "api.example.com",
                        "acceptance": ACCEPTANCE,
                        "dispatch": True,
                    }
                ]
            ),
        )
        llm.script(WORK_ROLE, _resp(_cand_call("c_prop")), _finish_with_proposed_id)
        turn1 = await _run_turn(env, llm, registry)
        assert (turn1.failed, turn1.any_task_ended) == (False, True)

        work, review = await _work_and_review(env)
        # The close named the candidate the tool returned (the second candidate
        # in the run), and the CODE created the review ``proposed`` bound to it.
        candidates = (await env.hunt.list_candidates(env.run_id)).item["candidates"]
        proposed = next(c for c in candidates if c["id"] != preexisting["id"])
        assert (work["status"], work["result"], work["candidate_id"]) == (
            "done",
            "candidate",
            str(proposed["id"]),
        )
        assert (review["kind"], review["status"], review["role"], review["result"]) == (
            "review",
            "proposed",
            REVIEWER,
            None,
        )
        assert review["candidate_id"] == str(proposed["id"])
        # Triage / testing stand-in (not what this test is about): the confirm
        # gate then depends on the review alone.
        await _confirm_prerequisites(env, proposed["id"])

        # Turn 2: the review step dispatches the proposed review; the reviewer
        # upholds it.
        llm.script("orchestrator", _orchestrator([]))
        llm.script(REVIEWER, _resp(_review_call("c_rev", verdict="upheld", reasons="flow 7 confirms")))
        turn2 = await _run_turn(env, llm, registry)
        assert (turn2.failed, turn2.any_task_ended) == (False, True)
        work, review = await _work_and_review(env)
        assert (review["status"], review["verdict"], review["verdict_reasons"], review["result"]) == (
            "done",
            "upheld",
            "flow 7 confirms",
            None,
        )
        assert work["review"] == {
            "task_id": review["id"],
            "status": "done",
            "verdict": "upheld",
            "reasons": "flow 7 confirms",
        }

        # Turn 3: the orchestrator confirms the candidate with the upheld
        # review in place -- it applies.
        llm.script(
            "orchestrator",
            _orchestrator([{"action": "update_candidate", "candidate_id": proposed["id"], "status": "confirmed"}]),
        )
        turn3 = await _run_turn(env, llm, registry)
        assert (turn3.failed, turn3.any_task_ended) == (False, False)
        stored = next(
            c for c in (await env.hunt.list_candidates(env.run_id)).item["candidates"]
            if c["id"] == proposed["id"]
        )
        assert stored["status"] == "confirmed"
    finally:
        await env.close()


@pytest.mark.asyncio
async def test_refuted_review_rejects_confirmation_and_leaves_the_candidate(tmp_path):
    env = await _make_env(tmp_path)
    try:
        preexisting = await _register_candidate(env)
        llm = _RouterLLM()
        registry = _registry(env)

        llm.script(
            "orchestrator",
            _orchestrator(
                [
                    {
                        "action": "create_task",
                        "role": WORK_ROLE,
                        "title": "Check the record read",
                        "host": "api.example.com",
                        "acceptance": ACCEPTANCE,
                        "dispatch": True,
                    }
                ]
            ),
        )
        llm.script(WORK_ROLE, _resp(_cand_call("c_prop")), _finish_with_proposed_id)
        await _run_turn(env, llm, registry)

        work, review = await _work_and_review(env)
        proposed_id = int(work["candidate_id"])
        assert proposed_id != preexisting["id"]
        # Triage / testing stand-in (not what this test is about): the confirm
        # gate then depends on the review alone.
        await _confirm_prerequisites(env, proposed_id)

        # Turn 2: the reviewer refutes the candidate.
        llm.script("orchestrator", _orchestrator([]))
        llm.script(
            REVIEWER,
            _resp(_review_call("c_rev", verdict="refuted", reasons="flow 7 is a 404, account B never read it")),
        )
        await _run_turn(env, llm, registry)
        work, review = await _work_and_review(env)
        assert (review["status"], review["verdict"], review["result"]) == ("done", "refuted", None)

        # Turn 3: the orchestrator tries to confirm: rejected (the only action,
        # so the orchestrator turn fails "all actions rejected"), the rejection
        # lands in hunt_events, and the candidate keeps its status.
        events_before = len(await _events(env))
        llm.script(
            "orchestrator",
            _orchestrator([{"action": "update_candidate", "candidate_id": proposed_id, "status": "confirmed"}]),
        )
        turn3 = await _run_turn(env, llm, registry)
        assert (turn3.failed, turn3.error) == (True, "all actions rejected")
        stored = next(
            c for c in (await env.hunt.list_candidates(env.run_id)).item["candidates"]
            if c["id"] == proposed_id
        )
        assert stored["status"] == "testing"
        new_events = (await _events(env))[events_before:]
        rejection_details = [
            e["payload"].get("detail")
            for e in new_events
            if isinstance(e.get("payload"), dict) and "orchestrator_rejected" in str(e["payload"].get("detail", ""))
        ]
        assert rejection_details == [
            f"orchestrator_rejected: update_candidate: confirmation needs an upheld review "
            f"for candidate {proposed_id} (refuted/inconclusive)"
        ]
    finally:
        await env.close()
