"""Per-role cost cap and the cost-driven closing call (pwnagent).

Covers:

- ``[pwnagent.max_cost_per_task_usd_by_role]``: factory default (reviewer
  0.30), merge over built-in, invalid entries (zero, negative, bool, NaN,
  text) logged at ERROR naming the key with only that role falling back, and
  the "largest wins" rule when ``max_cost_per_task_usd`` is raised above a
  role's built-in cap (:func:`resolve_max_cost_per_task`).
- ``run_turn`` resolves the role's cap into the loop's ``LoopLimits``
  (reviewer and another role).
- Cost-driven closing call at 80 % of the cap: a review gets only
  ``finish_review`` offered plus the cost instruction and closes with its
  verdict; a work task that does not close is forced ``partial`` with the
  cost header; a review that does not close is forced ``inconclusive`` with no
  further call.
- A review that jumps from <80 % to >=100 % asking for a tool is granted one
  closing call (the tool is not executed), within 1.5x the cap.
- A normal work task that jumps to >=100 % still blocks on "task cost cap".
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

import pytest
import pytest_asyncio
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from pwnproxy.ai.llm.models import LLMResponse, LLMToolCall
from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.config import (
    DEFAULT_MAX_COST_PER_TASK_BY_ROLE,
    PwnAgentConfig,
    load_pwnagent_config,
    resolve_max_cost_per_task,
)
from pwnproxy.services.pwnagent.loop import (
    COST_LAST_CALL_FRACTION,
    COST_LAST_CALL_REVIEW_OVERDRAFT,
    LoopLimits,
    LoopOutcome,
    LoopResult,
    SpecialistLoop,
)
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.step_budget import (
    FORCED_PARTIAL_HEADER,
    FORCED_PARTIAL_HEADER_COST,
    LAST_CALL_COST_INSTRUCTION,
    LAST_CALL_COST_INSTRUCTION_REVIEW,
    STEPS_REMAINING_BEGIN,
    last_call_cost_instruction,
)
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.tool_contract import (
    AskHumanArgs,
    FinishReviewArgs,
    FinishTaskArgs,
    ToolContext,
    ToolDefinition,
    ToolResult,
)
from pwnproxy.services.session.manager import ScopeConfig

CONFIG_LOGGER = "pwnproxy.services.pwnagent.config"
REVIEW_ROLE = "reviewer"
WORK_ROLE = "api-audit"
ACCEPTANCE = [
    {"id": "c1", "text": "A second account reads the record"},
    {"id": "c2", "text": "The read is logged"},
]
SCOPE = ScopeConfig({"in_scope": ["example.com"], "out_of_scope": [], "enabled": True})


# ── config: factory, merge, invalid, largest-wins rule ─────────────────────────


class TestResolveMaxCostPerTask:
    def test_factory_default_is_reviewer_030(self):
        assert dict(DEFAULT_MAX_COST_PER_TASK_BY_ROLE) == {"reviewer": 0.30}
        assert PwnAgentConfig().max_cost_per_task_usd_by_role == {"reviewer": 0.30}

    def test_role_with_builtin_uses_its_cap(self):
        assert resolve_max_cost_per_task(PwnAgentConfig(), "reviewer") == 0.30

    def test_role_without_entry_uses_max_cost_per_task_usd(self):
        assert resolve_max_cost_per_task(PwnAgentConfig(), "api-audit") == 0.15
        assert (
            resolve_max_cost_per_task(
                PwnAgentConfig(max_cost_per_task_usd=0.25), "api-audit"
            )
            == 0.25
        )

    def test_raised_default_above_030_uses_the_largest_for_the_reviewer(self, tmp_path):
        # The user raised the default to 0.50 and gave the reviewer no entry:
        # the factory merge gives the reviewer the larger of the two (0.50),
        # never 0.30. The rule lives in _role_cost_caps (load), and resolve
        # returns the entry as it stands.
        (tmp_path / "config.toml").write_text(
            "[pwnagent]\nmax_cost_per_task_usd = 0.50\n", encoding="utf-8"
        )
        config = load_pwnagent_config(tmp_path)
        assert config.max_cost_per_task_usd_by_role == {"reviewer": 0.50}
        assert resolve_max_cost_per_task(config, "reviewer") == 0.50

    def test_lowered_default_does_not_lower_the_builtin_reviewer_cap(self, tmp_path):
        (tmp_path / "config.toml").write_text(
            "[pwnagent]\nmax_cost_per_task_usd = 0.25\n", encoding="utf-8"
        )
        config = load_pwnagent_config(tmp_path)
        assert config.max_cost_per_task_usd_by_role == {"reviewer": 0.30}
        assert resolve_max_cost_per_task(config, "reviewer") == 0.30

    def test_a_user_entry_below_the_global_cap_wins_as_written(self):
        # An explicit user entry always wins, even when lower than
        # max_cost_per_task_usd.
        config = PwnAgentConfig(
            max_cost_per_task_usd_by_role={**DEFAULT_MAX_COST_PER_TASK_BY_ROLE, "reviewer": 0.10}
        )
        assert resolve_max_cost_per_task(config, "reviewer") == 0.10
        assert resolve_max_cost_per_task(PwnAgentConfig(), "reviewer") == 0.30

    def test_user_entry_overrides_only_that_role(self):
        config = PwnAgentConfig(
            max_cost_per_task_usd_by_role={
                **DEFAULT_MAX_COST_PER_TASK_BY_ROLE,
                "api-audit": 0.40,
            }
        )
        assert resolve_max_cost_per_task(config, "api-audit") == 0.40
        assert resolve_max_cost_per_task(config, "reviewer") == 0.30

    def test_a_non_factory_role_entry_below_the_global_cap_is_the_written_value(self):
        config = PwnAgentConfig(
            max_cost_per_task_usd_by_role={"api-audit": 0.05}
        )
        assert resolve_max_cost_per_task(config, "api-audit") == 0.05

    def test_none_uses_builtin_defaults(self):
        assert resolve_max_cost_per_task(None, "reviewer") == 0.30
        assert resolve_max_cost_per_task(None, "api-audit") == 0.15


class TestRoleCostConfigParsing:
    def _write(self, tmp_path, text: str) -> None:
        (tmp_path / "config.toml").write_text(text, encoding="utf-8")

    def _errors(self, caplog) -> list[str]:
        return [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]

    def test_table_overrides_builtin_and_merges(self, tmp_path, caplog):
        self._write(
            tmp_path,
            "[pwnagent.max_cost_per_task_usd_by_role]\napi-audit = 0.40\n",
        )
        with caplog.at_level(logging.ERROR, logger=CONFIG_LOGGER):
            config = load_pwnagent_config(tmp_path)
        assert self._errors(caplog) == []
        assert resolve_max_cost_per_task(config, "api-audit") == 0.40
        assert resolve_max_cost_per_task(config, "reviewer") == 0.30

    def test_explicit_lower_entry_for_a_factory_role_wins(self, tmp_path, caplog):
        self._write(tmp_path, "[pwnagent.max_cost_per_task_usd_by_role]\nreviewer = 0.10\n")
        with caplog.at_level(logging.ERROR, logger=CONFIG_LOGGER):
            config = load_pwnagent_config(tmp_path)
        assert self._errors(caplog) == []
        assert resolve_max_cost_per_task(config, "reviewer") == 0.10

    def test_factory_reviewer_cap_never_below_a_raised_default(self, tmp_path, caplog):
        self._write(
            tmp_path,
            "[pwnagent]\nmax_cost_per_task_usd = 0.50\n"
            "[pwnagent.max_cost_per_task_usd_by_role]\napi-audit = 0.40\n",
        )
        with caplog.at_level(logging.ERROR, logger=CONFIG_LOGGER):
            config = load_pwnagent_config(tmp_path)
        assert self._errors(caplog) == []
        assert resolve_max_cost_per_task(config, "reviewer") == 0.50
        assert resolve_max_cost_per_task(config, "api-audit") == 0.40

    @pytest.mark.parametrize(
        "line",
        [
            "api-audit = 0",
            "api-audit = 0.0",
            "api-audit = -0.5",
            "api-audit = true",
            'api-audit = "cheap"',
            "api-audit = nan",
            "api-audit = inf",
        ],
    )
    def test_invalid_entry_logs_the_key_and_only_that_role_falls_back(
        self, tmp_path, caplog, line
    ):
        self._write(
            tmp_path,
            f"[pwnagent.max_cost_per_task_usd_by_role]\n{line}\nreviewer = 0.5\n",
        )
        with caplog.at_level(logging.ERROR, logger=CONFIG_LOGGER):
            config = load_pwnagent_config(tmp_path)
        errors = self._errors(caplog)
        assert len(errors) == 1
        assert "max_cost_per_task_usd_by_role.api-audit" in errors[0]
        # The bad role falls back to max_cost_per_task_usd; the valid sibling applies.
        assert resolve_max_cost_per_task(config, "api-audit") == 0.15
        assert resolve_max_cost_per_task(config, "reviewer") == 0.5

    def test_invalid_builtin_role_falls_back_to_its_builtin(self, tmp_path, caplog):
        self._write(
            tmp_path,
            "[pwnagent.max_cost_per_task_usd_by_role]\nreviewer = 0\n",
        )
        with caplog.at_level(logging.ERROR, logger=CONFIG_LOGGER):
            config = load_pwnagent_config(tmp_path)
        errors = self._errors(caplog)
        assert len(errors) == 1
        assert "max_cost_per_task_usd_by_role.reviewer" in errors[0]
        # Built-in 0.30 survives (not the 0.15 default).
        assert resolve_max_cost_per_task(config, "reviewer") == 0.30

    def test_non_table_value_is_one_error_and_builtin_caps(self, tmp_path, caplog):
        self._write(tmp_path, "[pwnagent]\nmax_cost_per_task_usd_by_role = 5\n")
        with caplog.at_level(logging.ERROR, logger=CONFIG_LOGGER):
            config = load_pwnagent_config(tmp_path)
        errors = self._errors(caplog)
        assert len(errors) == 1
        assert "max_cost_per_task_usd_by_role" in errors[0]
        assert resolve_max_cost_per_task(config, "reviewer") == 0.30


class TestCostInstructionText:
    def test_cost_instruction_says_the_cost_budget_not_the_steps(self):
        assert "per-task cost budget" in LAST_CALL_COST_INSTRUCTION
        assert "not the step limit" in LAST_CALL_COST_INSTRUCTION
        assert "finish_task" in LAST_CALL_COST_INSTRUCTION
        assert "finish_review" in LAST_CALL_COST_INSTRUCTION_REVIEW
        assert "inconclusive" in LAST_CALL_COST_INSTRUCTION_REVIEW
        assert last_call_cost_instruction(is_review=True) == LAST_CALL_COST_INSTRUCTION_REVIEW
        assert last_call_cost_instruction(is_review=False) == LAST_CALL_COST_INSTRUCTION

    def test_cost_last_call_fraction_is_080(self):
        assert COST_LAST_CALL_FRACTION == 0.8
        assert COST_LAST_CALL_REVIEW_OVERDRAFT == 1.5


# ── loop fixture ───────────────────────────────────────────────────────────────


class _HostArgs(BaseModel):
    host: str = Field(min_length=1)


@dataclass
class _Env:
    service: PwnAgentService
    hunt: HuntService
    agents: AgentsStorage
    run_id: str
    task_id: str
    recorder: list[tuple[str, ToolContext, BaseModel]] = field(default_factory=list)
    engines: tuple[AsyncEngine, ...] = ()

    async def dispose(self) -> None:
        for engine in self.engines:
            await engine.dispose()

    async def stored_state(self):
        return (await self.service.get_task(self.task_id)).item["agent_state"]


async def _make_env(
    tmp_path,
    *,
    subdir: str = "env",
    kind: str = "work",
    budget: int = 3,
    modes: dict[str, str] | None = None,
) -> _Env:
    base = tmp_path / f"{subdir}-{kind}-{len(list(tmp_path.iterdir()))}"
    base.mkdir(parents=True, exist_ok=True)
    hunt_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'hunt.db').as_posix()}")
    await HuntStorage(hunt_engine).create_table()
    await PwnAgentStorage(hunt_engine).create_table()
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'agents.db').as_posix()}")
    agents = AgentsStorage(agents_engine)
    await agents.create_table()
    hunt = HuntService(hunt_engine)
    service = PwnAgentService(hunt_engine)
    run_id = (await hunt.create_run()).item["id"]
    role = REVIEW_ROLE if kind == "review" else WORK_ROLE
    await agents.create_agent(
        role, name="Specialist", system_prompt="You are a specialist.", model="fake/model-1"
    )
    merged = {name: "allow" for name in ("search_flows", "ask_human", "finish_task", "finish_review")}
    merged.update(modes or {})
    for tool, mode in merged.items():
        await agents.set_tool(role, tool, mode)  # type: ignore[arg-type]
    task_id = (
        (
            await service.create_task(
                run_id,
                title="Check the users endpoint",
                role=role,
                created_by="agent:orchestrator",
                host="example.com",
                question="Is /api/users reachable without auth?",
                hypothesis="Missing auth check on the handler.",
                budget=budget if kind == "work" else 0,
                acceptance=ACCEPTANCE,
                kind=kind,
                review_requested=False,
            )
        )
        .item["id"]
    )
    await service.patch_task(task_id, status="in_progress")
    return _Env(
        service=service,
        hunt=hunt,
        agents=agents,
        run_id=run_id,
        task_id=task_id,
        engines=(hunt_engine, agents_engine),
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


def _registry(recorder, *, role: str = WORK_ROLE):
    async def handler(ctx: ToolContext, args: BaseModel) -> ToolResult:
        recorder.append(("search_flows", ctx, args))
        return ToolResult(ok=True, content="search_flows result")

    return {
        "search_flows": ToolDefinition(
            name="search_flows", description="Search flows.", tool_class="local",
            args_model=_HostArgs, handler=handler,
        ),
        "ask_human": ToolDefinition(
            name="ask_human", description="Ask a person.", tool_class="local", args_model=AskHumanArgs,
        ),
        "finish_task": ToolDefinition(
            name="finish_task", description="Close the task.", tool_class="local",
            args_model=FinishTaskArgs,
        ),
        "finish_review": ToolDefinition(
            name="finish_review", description="Close a review.", tool_class="local",
            args_model=FinishReviewArgs,
        ),
    }


def _test_llm_settings():
    from pwnproxy.ai.llm.config import LLMSettings, ProviderSettings

    return LLMSettings(
        provider=None,
        fallback_chain=[],
        openai=ProviderSettings(
            model="fake-1",
            api_key="sk-test-openai-0000000000",
            base_url="https://fake.invalid/api/v1",
            model_ids="prefixed",
        ),
        anthropic=ProviderSettings(model="claude-3-5-haiku-latest", api_key=None),
        ollama=ProviderSettings(model="ollama-model"),
    )


def _loop(env: _Env, fake: FakeLLMClient, *, role: str, limits: LoopLimits | None = None):
    return SpecialistLoop(
        service=env.service,
        agents=env.agents,
        get_scope=lambda: SCOPE,
        llm=fake,
        registry=_registry(env.recorder, role=role),
        limits=limits if limits is not None else LoopLimits(),
        llm_settings=_test_llm_settings(),
    )


def _resp(*, calls=(), cost=None, text=""):
    return LLMResponse(
        text=text, provider="fake", model="fake-1", tool_calls=list(calls), cost_usd=cost
    )


def _call(cid: str, name: str, arguments: dict) -> LLMToolCall:
    return LLMToolCall(id=cid, name=name, arguments=arguments)


def _finish(cid="c_finish", status="clean", summary="nothing found", criteria=None):
    arguments: dict = {"status": status, "summary": summary}
    if criteria is not None:
        arguments["criteria"] = criteria
    return _call(cid, "finish_task", arguments)


def _review(cid="c_review", verdict="upheld", reasons="the evidence holds"):
    return _call(cid, "finish_review", {"verdict": verdict, "reasons": reasons})


def _executed_names(env: _Env) -> list[str]:
    return [name for name, _ctx, _args in env.recorder]


# ── turn wiring: the role's cost cap reaches the loop ──────────────────────────


@pytest.mark.asyncio
async def test_run_turn_resolves_the_role_cost_cap_for_each_specialist(tmp_path, monkeypatch):
    """run_turn builds each SpecialistLoop with the role's own cost cap."""
    from pwnproxy.services.pwnagent import turn as turn_module
    from pwnproxy.services.pwnagent.orchestrator import OrchestratorTurnResult

    env = await _make_env(tmp_path)
    try:
        seen: list[float] = []

        class RecordingLoop:
            def __init__(self, *, limits, **kwargs):
                seen.append(limits.max_cost_usd)

            async def run(self, task_id, resume=None):
                return LoopResult(outcome=LoopOutcome.DONE, status="clean", summary="ok")

        async def fake_orchestrator(deps, llm, *, run_id, trigger, trigger_ref, max_parallel_tasks):
            return OrchestratorTurnResult(
                applied=(), rejected=(), dispatched_task_ids=(), responses=(), failed=False, error=None,
            )

        monkeypatch.setattr(turn_module, "SpecialistLoop", RecordingLoop)
        monkeypatch.setattr(turn_module, "run_orchestrator_turn", fake_orchestrator)
        # Work role with an entry in the map, and reviewer with the built-in.
        await turn_module.run_turn(
            _deps(env),
            FakeLLMClient([]),
            run_id=env.run_id,
            trigger="manual",
            trigger_ref=None,
            limits=LoopLimits(max_cost_usd=0.15),
            max_parallel_tasks=1,
            max_cost_by_role={REVIEW_ROLE: 0.30, WORK_ROLE: 0.40},
        )
        assert seen == [0.40]
    finally:
        await env.dispose()


@pytest.mark.asyncio
async def test_run_turn_gives_the_reviewer_its_own_higher_cap(tmp_path, monkeypatch):
    from pwnproxy.services.pwnagent import turn as turn_module
    from pwnproxy.services.pwnagent.orchestrator import OrchestratorTurnResult

    env = await _make_env(tmp_path, kind="review")
    try:
        seen: list[float] = []

        class RecordingLoop:
            def __init__(self, *, limits, **kwargs):
                seen.append(limits.max_cost_usd)

            async def run(self, task_id, resume=None):
                return LoopResult(outcome=LoopOutcome.DONE, status=None)

        async def fake_orchestrator(deps, llm, *, run_id, trigger, trigger_ref, max_parallel_tasks):
            return OrchestratorTurnResult(
                applied=(), rejected=(), dispatched_task_ids=(), responses=(), failed=False, error=None,
            )

        monkeypatch.setattr(turn_module, "SpecialistLoop", RecordingLoop)
        monkeypatch.setattr(turn_module, "run_orchestrator_turn", fake_orchestrator)
        await turn_module.run_turn(
            _deps(env),
            FakeLLMClient([]),
            run_id=env.run_id,
            trigger="manual",
            trigger_ref=None,
            limits=LoopLimits(max_cost_usd=0.15),
            max_parallel_tasks=1,
            max_cost_by_role={REVIEW_ROLE: 0.30, WORK_ROLE: 0.40},
        )
        assert seen == [0.30]
    finally:
        await env.dispose()


def _deps(env: _Env):
    from pwnproxy.services.pwnagent.orchestrator import OrchestratorDeps

    return OrchestratorDeps(
        pwnagent=env.service, hunt=env.hunt, agents=env.agents, get_scope=lambda: SCOPE
    )


# ── review at 80 % gets only finish_review and closes with its verdict ─────────


@pytest.mark.asyncio
async def test_review_at_80_percent_gets_only_finish_review_and_closes(make_env):
    env = await make_env(kind="review")
    # Cap 0.125 (80 % = 0.10): step 1 costs 0.109375 (>=80 %), so step 2 is
    # the closing call; it closes with its verdict and crosses the cap exactly.
    fake = FakeLLMClient(
        [
            _resp(calls=[_call("c1", "search_flows", {"host": "example.com"})], cost=0.109375),
            _resp(calls=[_review(verdict="upheld", reasons="the evidence holds")], cost=0.015625),
        ]
    )
    result = await _loop(env, fake, role=REVIEW_ROLE, limits=LoopLimits(max_cost_usd=0.125)).run(
        env.task_id
    )
    assert result == LoopResult(
        outcome=LoopOutcome.DONE,
        status=None,
        summary="the evidence holds",
        verdict="upheld",
        verdict_reasons="the evidence holds",
        steps=2,
        cost_usd=0.125,
        model="fake-1",
    )
    # Step 1 offered every tool; step 2 (the closing call) only finish_review.
    assert [tool.name for tool in fake.calls[1].tools or []] == ["finish_review"]
    last_message = fake.calls[1].messages[-1]
    assert last_message.role == "user"
    assert LAST_CALL_COST_INSTRUCTION_REVIEW in last_message.content
    assert STEPS_REMAINING_BEGIN in last_message.content
    assert _executed_names(env) == ["search_flows"]


# ── review at 80 % that does not close -> inconclusive, no extra call ──────────


@pytest.mark.asyncio
async def test_review_at_80_percent_that_does_not_close_is_inconclusive_without_another_call(
    make_env,
):
    env = await make_env(kind="review")
    fake = FakeLLMClient(
        [
            _resp(calls=[_call("c1", "search_flows", {"host": "example.com"})], cost=0.109375),
            # Closing call answered with free text, no finish_review.
            _resp(text="ran out of budget before deciding", cost=0.015625),
        ]
    )
    result = await _loop(env, fake, role=REVIEW_ROLE, limits=LoopLimits(max_cost_usd=0.125)).run(
        env.task_id
    )
    assert result.outcome is LoopOutcome.DONE
    assert result.verdict == "inconclusive"
    assert result.summary is not None
    assert result.summary.startswith(FORCED_PARTIAL_HEADER_COST)
    assert "ran out of budget before deciding" in result.verdict_reasons
    assert result.steps == 2
    assert len(fake.calls) == 2
    assert _executed_names(env) == ["search_flows"]


# ── work at 80 % that does not close -> partial with the cost header ───────────


@pytest.mark.asyncio
async def test_work_at_80_percent_that_does_not_close_is_partial_with_cost_header(make_env):
    env = await make_env(kind="work")
    fake = FakeLLMClient(
        [
            _resp(calls=[_call("c1", "search_flows", {"host": "example.com"})], cost=0.109375),
            _resp(text="still checking", cost=0.015625),
        ]
    )
    result = await _loop(env, fake, role=WORK_ROLE, limits=LoopLimits(max_cost_usd=0.125)).run(
        env.task_id
    )
    assert result.outcome is LoopOutcome.DONE
    assert result.status == "partial"
    assert result.summary is not None
    assert result.summary.startswith(FORCED_PARTIAL_HEADER_COST)
    assert not result.summary.startswith(FORCED_PARTIAL_HEADER)
    assert "Closed by the cost budget" in result.summary
    assert "still checking" in result.summary
    assert "Tools run: search_flows." in result.summary


# ── review jumping <80 % to >=100 % asking for a tool -> one close call ─────────


@pytest.mark.asyncio
async def test_review_jump_to_cap_asking_a_tool_gets_one_close_call_and_closes(make_env):
    env = await make_env(kind="review")
    # Cap 0.125 (80 % = 0.10): step 1 costs 0.03125 (<80 %), step 2 crosses the
    # cap with a tool call (0.03125 + 0.09375 = 0.125 >= 0.125, under 1.5x).
    fake = FakeLLMClient(
        [
            _resp(calls=[_call("c1", "search_flows", {"host": "example.com"})], cost=0.03125),
            _resp(calls=[_call("c2", "search_flows", {"host": "example.com"})], cost=0.09375),
            _resp(calls=[_review(verdict="refuted", reasons="no evidence")], cost=0.015625),
        ]
    )
    result = await _loop(env, fake, role=REVIEW_ROLE, limits=LoopLimits(max_cost_usd=0.125)).run(
        env.task_id
    )
    assert result == LoopResult(
        outcome=LoopOutcome.DONE,
        status=None,
        summary="no evidence",
        verdict="refuted",
        verdict_reasons="no evidence",
        steps=3,
        cost_usd=0.140625,
        model="fake-1",
    )
    # The tool asked on the crossing call never ran; only the step-1 tool did.
    assert _executed_names(env) == ["search_flows"]
    # Step 3 (the granted closing call) offered only finish_review with the
    # cost instruction.
    assert [tool.name for tool in fake.calls[2].tools or []] == ["finish_review"]
    assert LAST_CALL_COST_INSTRUCTION_REVIEW in fake.calls[2].messages[-1].content
    # The crossing call's tool got its answer message (never unanswered).
    saved_history = (await env.stored_state())["history"]
    c2 = next(m for m in saved_history if m.get("role") == "tool" and m.get("tool_call_id") == "c2")
    assert c2["content"] == "error: task cost cap"


@pytest.mark.asyncio
async def test_review_jump_to_cap_asking_a_tool_that_does_not_close_is_inconclusive(make_env):
    env = await make_env(kind="review")
    fake = FakeLLMClient(
        [
            _resp(calls=[_call("c1", "search_flows", {"host": "example.com"})], cost=0.03125),
            _resp(calls=[_call("c2", "search_flows", {"host": "example.com"})], cost=0.09375),
            _resp(text="no verdict", cost=0.015625),
        ]
    )
    result = await _loop(env, fake, role=REVIEW_ROLE, limits=LoopLimits(max_cost_usd=0.125)).run(
        env.task_id
    )
    assert result.outcome is LoopOutcome.DONE
    assert result.verdict == "inconclusive"
    assert result.summary is not None
    assert result.summary.startswith(FORCED_PARTIAL_HEADER_COST)
    assert len(fake.calls) == 3
    assert _executed_names(env) == ["search_flows"]


# ── work jumping to >=100 % -> blocked as today ─────────────────────────────────


@pytest.mark.asyncio
async def test_work_jump_to_cap_stays_blocked_on_task_cost_cap(make_env):
    env = await make_env(kind="work")
    fake = FakeLLMClient(
        [
            _resp(calls=[_call("c1", "search_flows", {"host": "example.com"})], cost=0.03125),
            _resp(calls=[_call("c2", "search_flows", {"host": "example.com"})], cost=0.09375),
        ]
    )
    result = await _loop(env, fake, role=WORK_ROLE, limits=LoopLimits(max_cost_usd=0.125)).run(
        env.task_id
    )
    assert result == LoopResult(
        outcome=LoopOutcome.BLOCKED,
        reason="task cost cap",
        steps=2,
        cost_usd=0.125,
        model="fake-1",
    )
    assert _executed_names(env) == ["search_flows"]


# ── a review beyond 1.5x the cap is not granted a closing call ──────────────────


@pytest.mark.asyncio
async def test_review_jump_beyond_1_5x_cap_is_not_granted_a_closing_call(make_env):
    env = await make_env(kind="review")
    # Cap 0.125: 0.03125 then a crossing call costing 0.1875 -> 0.21875, at or
    # above 1.5x the cap (0.1875): no closing call.
    fake = FakeLLMClient(
        [
            _resp(calls=[_call("c1", "search_flows", {"host": "example.com"})], cost=0.03125),
            _resp(calls=[_call("c2", "search_flows", {"host": "example.com"})], cost=0.1875),
        ]
    )
    result = await _loop(env, fake, role=REVIEW_ROLE, limits=LoopLimits(max_cost_usd=0.125)).run(
        env.task_id
    )
    assert result == LoopResult(
        outcome=LoopOutcome.BLOCKED,
        reason="task cost cap",
        steps=2,
        cost_usd=0.21875,
        model="fake-1",
    )
    assert _executed_names(env) == ["search_flows"]


# ── restart never grants a second closing call ─────────────────────────────────


@pytest.mark.asyncio
async def test_restart_after_a_closing_call_does_not_grant_a_second_one(make_env):
    """The closing call is persisted (``cost_last_call_spent``) so a restart
    mid-task never grants another one."""
    env = await make_env(kind="work")
    fake1 = FakeLLMClient(
        [
            _resp(calls=[_call("c1", "search_flows", {"host": "example.com"})], cost=0.109375),
            # Closing call asks for a tool instead of closing: forced partial.
            _resp(calls=[_call("c2", "search_flows", {"host": "example.com"})], cost=0.015625),
        ]
    )
    first = await _loop(env, fake1, role=WORK_ROLE, limits=LoopLimits(max_cost_usd=0.125)).run(
        env.task_id
    )
    assert first.outcome is LoopOutcome.DONE
    assert first.status == "partial"
    assert first.summary is not None
    assert first.summary.startswith(FORCED_PARTIAL_HEADER_COST)
    saved = await env.stored_state()
    assert saved["cost_last_call_spent"] is True
    # Only one closing call ever offered; the tool on it was never executed.
    assert len(fake1.calls) == 2
    assert _executed_names(env) == ["search_flows"]


def _state_with(*, spent: float, cost_last_call_spent: bool) -> dict:
    return {
        "v": 1,
        "history": [
            {
                "role": "assistant",
                "content": "checked the users endpoint",
                "tool_calls": [],
                "tool_call_id": None,
                "provider_state": None,
                "provider_state_b64": None,
            }
        ],
        "steps": 1,
        "request_calls": 0,
        "external_calls": 0,
        "known_cost_usd": spent,
        "cost_unknown_calls": 0,
        "budget_warned_step": None,
        "bad_streak": 0,
        "invalid_closes": 0,
        "cost_last_call_spent": cost_last_call_spent,
        "model": "fake-1",
        "pending": None,
    }


@pytest.mark.asyncio
async def test_restart_checkpoint_with_the_closing_call_spent_closes_without_a_model_call(make_env):
    """A restart mid-task with the closing call already spent and the spend at
    or above 80 %: no model call at all -- forced close from the checkpoint
    (work partial with the cost header, never blocked)."""
    env = await make_env(kind="work")
    await env.service.patch_task(
        env.task_id, agent_state=_state_with(spent=0.109375, cost_last_call_spent=True)
    )
    fake = FakeLLMClient([])  # any model call would raise LLMError
    result = await _loop(env, fake, role=WORK_ROLE, limits=LoopLimits(max_cost_usd=0.125)).run(
        env.task_id
    )
    assert result.outcome is LoopOutcome.DONE
    assert result.status == "partial"
    assert result.summary is not None
    assert result.summary.startswith(FORCED_PARTIAL_HEADER_COST)
    assert result.steps == 1
    assert fake.calls == []
    assert _executed_names(env) == []


@pytest.mark.asyncio
async def test_restart_checkpoint_with_the_closing_call_spent_review_closes_inconclusive(make_env):
    env = await make_env(kind="review")
    await env.service.patch_task(
        env.task_id, agent_state=_state_with(spent=0.109375, cost_last_call_spent=True)
    )
    fake = FakeLLMClient([])
    result = await _loop(env, fake, role=REVIEW_ROLE, limits=LoopLimits(max_cost_usd=0.125)).run(
        env.task_id
    )
    assert result.outcome is LoopOutcome.DONE
    assert result.status is None
    assert result.verdict == "inconclusive"
    assert result.summary is not None
    assert result.summary.startswith(FORCED_PARTIAL_HEADER_COST)
    assert fake.calls == []


@pytest.mark.asyncio
async def test_work_resumed_with_spent_between_cap_and_1_5x_is_blocked_without_a_closing_call(
    make_env,
):
    """Point 2: the closing call ceiling for a work task is 1.0x the cap. A
    resume whose spend sits between 1.0x and 1.5x gets no closing call and
    blocks on the cap (no model call)."""
    env = await make_env(kind="work")
    await env.service.patch_task(
        env.task_id, agent_state=_state_with(spent=0.15625, cost_last_call_spent=False)
    )
    fake = FakeLLMClient([])
    result = await _loop(env, fake, role=WORK_ROLE, limits=LoopLimits(max_cost_usd=0.125)).run(
        env.task_id
    )
    assert result == LoopResult(
        outcome=LoopOutcome.BLOCKED,
        reason="task cost cap",
        steps=1,
        model="fake-1",
    )
    assert fake.calls == []


@pytest.mark.asyncio
async def test_review_last_allowed_step_crossing_the_cap_names_cost_as_the_cause(make_env):
    """Point 4: a review that crosses the cost cap on its last allowed step
    (max_steps > 0) closes forced with the COST header, never the steps one."""
    env = await make_env(kind="review")
    # max_steps=2: step 1 is normal (0.03125 < 80 %), step 2 is the last
    # allowed step and crosses the cap (0.03125 + 0.09375 = 0.125 == cap).
    fake = FakeLLMClient(
        [
            _resp(calls=[_call("c1", "search_flows", {"host": "example.com"})], cost=0.03125),
            _resp(calls=[_call("c2", "search_flows", {"host": "example.com"})], cost=0.09375),
        ]
    )
    result = await _loop(
        env, fake, role=REVIEW_ROLE, limits=LoopLimits(max_steps=2, max_cost_usd=0.125)
    ).run(env.task_id)
    assert result.outcome is LoopOutcome.DONE
    assert result.verdict == "inconclusive"
    assert result.summary is not None
    assert result.summary.startswith(FORCED_PARTIAL_HEADER_COST)
    assert not result.summary.startswith(FORCED_PARTIAL_HEADER)
    assert "Steps used: 2 of 2." in result.summary


def test_forced_partial_summary_with_no_step_limit_says_so():
    from pwnproxy.services.pwnagent.step_budget import forced_partial_summary

    summary = forced_partial_summary(
        last_text="ran out of cost",
        executed_tools=["search_flows"],
        steps=4,
        max_steps=0,
        cause="cost",
    )
    assert summary.startswith(FORCED_PARTIAL_HEADER_COST)
    assert "Steps used: 4 (no step limit).\n" in summary
    assert "of 0" not in summary
