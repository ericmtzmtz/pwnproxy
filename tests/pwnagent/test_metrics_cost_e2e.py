"""End-to-end per-role cost: real ``run_turn``, real ledger, exact sums (8.3).

A scripted LLM answers the orchestrator and one specialist loop. Each call
writes its own usage row into a TEMPORARY ``ai_usage.db`` using the
``request.run_id`` the loop/orchestrator put on the request and the ``agent``
keyword the call carried -- the same two values the production
``UnifiedLLMClient`` forwards to ``UsageLedger.record_ok``. ``collect_role_metrics``
then reads that file by run id and must sum exactly per role:

- the orchestrator's cost lands on ``orchestrator`` only and is never added to
  a specialist (no specialist role gets the orchestrator's spend);
- a priced answer and an unpriced answer of the same role -> the known cost
  plus ``cost_unknown_calls: 1``;
- ``rows_for_run`` carries the run id of THIS run, so a second run's spend
  never leaks into the first one's answer.

Nothing touches ``~/.pwnproxy``: the ledger is a file under ``tmp_path``.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from pwnproxy.ai.llm.models import LLMRequest, LLMResponse, LLMToolCall
from pwnproxy.ai.llm.usage import UsageLedger
from pwnproxy.services.agents.seeds import seed_default_agents, seed_new_agents
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent import turn
from pwnproxy.services.pwnagent.loop import LoopLimits
from pwnproxy.services.pwnagent.metrics import collect_role_metrics
from pwnproxy.services.pwnagent.orchestrator import OrchestratorDeps
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.tools import build_tool_registry
from pwnproxy.services.session.manager import ScopeConfig

SCOPE = ScopeConfig({"enabled": True, "in_scope": ["*.example.com"], "out_of_scope": []})
WORK_ROLE = "api-audit"


class _LedgerLLM:
    """Scripted client that writes one usage row per call, like the real one."""

    def __init__(self, ledger: UsageLedger) -> None:
        self._ledger = ledger
        self._queues: dict[str, list[Any]] = {}
        self.calls: list[tuple[str, LLMRequest]] = []

    def script(self, agent: str, *items: Any) -> _LedgerLLM:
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
        response = (
            item if isinstance(item, LLMResponse) else LLMResponse(text=str(item), provider="fake", model="fake-1")
        )
        # Exactly what UnifiedLLMClient.generate does with request.run_id:
        # stamp the run on the row, next to the role key of this call.
        await self._ledger.record_ok(response, workflow=workflow, operation=operation, agent=agent, run_id=request.run_id or "")
        return response

    def requests_for(self, agent: str) -> list[LLMRequest]:
        return [req for name, req in self.calls if name == agent]


class _Env:
    def __init__(self, service, hunt, agents, run_id, deps, engines, ledger) -> None:
        self.service = service
        self.hunt = hunt
        self.agents = agents
        self.run_id = run_id
        self.deps = deps
        self.engines: tuple[AsyncEngine, ...] = engines
        self.ledger = ledger

    async def close(self) -> None:
        for engine in self.engines:
            await engine.dispose()


async def _make_env(tmp_path) -> _Env:
    hunt_engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await HuntStorage(hunt_engine).create_table()
    await PwnAgentStorage(hunt_engine).create_table()
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}")
    agents = AgentsStorage(agents_engine)
    await agents.create_table()
    await seed_default_agents(agents)
    await seed_new_agents(agents)
    hunt = HuntService(hunt_engine)
    service = PwnAgentService(hunt_engine)
    run_id = (await hunt.create_run()).item["id"]
    deps = OrchestratorDeps(
        pwnagent=service, hunt=hunt, agents=agents, get_scope=lambda: SCOPE
    )
    ledger_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'ai_usage.db').as_posix()}"
    )
    ledger = UsageLedger(ledger_engine)
    return _Env(
        service, hunt, agents, run_id, deps, (hunt_engine, agents_engine, ledger_engine), ledger
    )


def _orchestrator(actions: list[dict[str, Any]]) -> str:
    return json.dumps({"actions": actions})


def _resp(*calls: LLMToolCall, text: str = "", cost: float | None = None) -> LLMResponse:
    return LLMResponse(
        text=text, provider="fake", model="fake-1", cost_usd=cost, tool_calls=list(calls)
    )


def _call(cid: str, name: str, arguments: dict) -> LLMToolCall:
    return LLMToolCall(id=cid, name=name, arguments=arguments)


def _finish(cid: str = "c_finish", *, cost: float | None = None) -> LLMResponse:
    return _resp(
        _call(
            cid,
            "finish_task",
            {
                "status": "clean",
                "summary": "done",
                "criteria": [{"id": "c1", "met": "yes", "evidence": "flow 7"}],
            },
        ),
        cost=cost,
    )


def _registry(env: _Env) -> dict[str, Any]:
    async def _no_sleep(_seconds: float) -> None:
        return None

    from pwnproxy.services.pwnagent.api_client import ApiReply

    class _Api:
        async def call(self, method: str, path: str, *, params=None, json=None) -> ApiReply:
            raise AssertionError(f"unexpected API call: {method} {path}")

    full = build_tool_registry(_Api(), sleep=_no_sleep)
    return {
        "finish_task": full["finish_task"],
        "finish_review": full["finish_review"],
        "propose_task": full["propose_task"],
        "search_flows": full["search_flows"],
    }


async def _seed_task(env: _Env) -> dict[str, Any]:
    task = (
        await env.service.create_task(
            env.run_id,
            title="Check the users API",
            role=WORK_ROLE,
            created_by="orchestrator",
            host="api.example.com",
            acceptance=[{"id": "c1", "text": "A second account reads the record"}],
        )
    ).item
    await env.service.patch_task(task["id"], status="in_progress")
    return task


@pytest.mark.asyncio
async def test_the_route_sums_the_exact_cost_per_role_from_this_runs_rows(tmp_path):
    env = await _make_env(tmp_path)
    try:
        task = await _seed_task(env)
        llm = _LedgerLLM(env.ledger)
        # orchestrator answers (one priced call), the specialist runs two
        # steps: the first unpriced, the second priced and closing the task.
        llm.script("orchestrator", _orchestrator([]))
        llm.script(
            WORK_ROLE,
            _resp(text="", cost=None),
            _finish(cost=0.5),
        )

        result = await turn.run_turn(
            env.deps,
            llm,
            run_id=env.run_id,
            trigger="manual",
            trigger_ref=None,
            limits=LoopLimits(max_request_calls=0),
            max_parallel_tasks=2,
            registry=_registry(env),
            turn_id=None,
        )
        assert (result.failed, result.ended_task_ids) == (False, (task["id"],))

        # Every request the loop and the orchestrator built carried this run.
        run_ids = {name: {req.run_id for req in llm.requests_for(name)} for name in ("orchestrator", WORK_ROLE)}
        assert run_ids == {"orchestrator": {env.run_id}, WORK_ROLE: {env.run_id}}

        metrics = await collect_role_metrics(env.service, run_id=env.run_id, ledger=env.ledger)

        assert metrics == {
            "run_id": env.run_id,
            "roles": [
                {
                    "role": WORK_ROLE,
                    "tasks": {
                        "total": 1,
                        "open": 0,
                        "candidate": 0,
                        "clean": 1,
                        "partial": 0,
                        "blocked": 0,
                        "discarded": 0,
                        "unknown": 0,
                    },
                    "cost": 0.5,
                    "cost_unknown_calls": 1,
                    "reviewed": 0,
                    "refuted": 0,
                    "refuted_percent": None,
                    "proposals": {
                        "proposed": 0,
                        "approved": 0,
                        "discarded": 0,
                        "pending": 0,
                        "useful": 0,
                    },
                }
            ],
        }
        # The orchestrator spent money too, and it is NOT folded into the
        # specialist: `_LedgerLLM` wrote its row under its own role key.
        orchestrator_rows = [
            row for row in await env.ledger.rows_for_run(env.run_id) if row["agent"] == "orchestrator"
        ]
        assert len(orchestrator_rows) == 1
    finally:
        await env.close()


@pytest.mark.asyncio
async def test_a_second_runs_spend_never_leaks_into_the_first_runs_answer(tmp_path):
    env = await _make_env(tmp_path)
    try:
        await _seed_task(env)
        llm = _LedgerLLM(env.ledger)
        llm.script("orchestrator", _orchestrator([]))
        llm.script(WORK_ROLE, _finish(cost=0.5))
        await turn.run_turn(
            env.deps,
            llm,
            run_id=env.run_id,
            trigger="manual",
            trigger_ref=None,
            limits=LoopLimits(max_request_calls=0),
            max_parallel_tasks=2,
            registry=_registry(env),
            turn_id=None,
        )
        first = await collect_role_metrics(env.service, run_id=env.run_id, ledger=env.ledger)

        # Second run of the same project: its own row, its own cost.
        other_run = (await env.hunt.create_run()).item["id"]
        await env.service.create_task(
            other_run,
            title="Second run work",
            role=WORK_ROLE,
            created_by="orchestrator",
            host="api.example.com",
        )
        await env.ledger.record_ok(
            LLMResponse(text="ok", provider="fake", model="fake-1", cost_usd=1.75),
            agent=WORK_ROLE,
            run_id=other_run,
        )

        second = await collect_role_metrics(env.service, run_id=other_run, ledger=env.ledger)

        assert (
            first["run_id"],
            [(r["role"], r["cost"], r["cost_unknown_calls"]) for r in first["roles"]],
        ) == (env.run_id, [(WORK_ROLE, 0.5, 0)])
        assert (
            second["run_id"],
            [(r["role"], r["cost"], r["cost_unknown_calls"]) for r in second["roles"]],
        ) == (other_run, [(WORK_ROLE, 1.75, 0)])
    finally:
        await env.close()
