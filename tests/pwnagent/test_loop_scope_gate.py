"""Scope gate of the specialist loop (Capa 1, design D0, task 0.8).

The loop judges every ``request`` tool call against the LIVE scope before the
request budget, the ``ask`` permission and execution — fresh calls and calls
resumed from a checkpoint alike. Real temporary SQLite for both stores, a
scripted ``FakeLLMClient`` and fake tools: no network, no real model, never
``~/.pwnproxy``.

Expected values come from the contract (design D0 + target policy wording),
never from running the code: the refusal message is the one
``build_target_blocked_message`` publishes, the reasons are the target-policy
codes, and a refusal never sends, never spends budget and never creates an
approval.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

import pytest
import pytest_asyncio
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from pwnproxy.ai.llm.models import LLMResponse, LLMToolCall
from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.loop import (
    LoopLimits,
    LoopOutcome,
    LoopResult,
    ResumeInput,
    ScopeRefusal,
    SpecialistLoop,
)
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.tool_contract import (
    AskHumanArgs,
    FinishTaskArgs,
    RequestTarget,
    ToolContext,
    ToolDefinition,
    ToolResult,
)
from pwnproxy.services.pwnagent.tools import (
    RepeaterSendArgs,
    ReplayFlowArgs,
    TriggerScanArgs,
    repeater_send_targets,
    replay_flow_targets,
    trigger_scan_targets,
)
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared import canary as canary_module

ROLE = "api-audit"
IN_SCOPE_HOST = "example.com"
OUT_HOST = "evil.example"
DNS_DOMAIN = "oob.pwnproxy.local"

#: The exact refusal sentences the target policy publishes.
OUT_OF_SCOPE_MSG = "Out of scope: {url}. Add them to the scope or remove them."
SCOPE_OFF_MSG = "The scope is off. Turn the scope on and add at least one target."
NO_RULES_MSG = "The scope has no include rules. Add at least one target."


class _UrlArgs(BaseModel):
    url: str


@dataclass
class _Env:
    service: PwnAgentService
    hunt: HuntService
    agents: AgentsStorage
    run_id: str
    task_id: str
    recorder: list[tuple[str, ToolContext, BaseModel]] = field(default_factory=list)
    refusals: list[ScopeRefusal] = field(default_factory=list)
    engines: tuple[AsyncEngine, ...] = ()

    async def dispose(self) -> None:
        for engine in self.engines:
            await engine.dispose()

    async def stored_state(self):
        return (await self.service.get_task(self.task_id)).item["agent_state"]

    async def stored_events(self) -> list[dict]:
        change = await self.hunt.list_events(run_id=self.run_id, limit=1000)
        return change.item["events"]


async def _make_env(
    tmp_path,
    *,
    subdir: str = "env",
    budget: int | None = 5,
    modes: dict[str, str] | None = None,
) -> _Env:
    base = tmp_path / subdir
    base.mkdir(parents=True, exist_ok=True)
    hunt_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'hunt.db').as_posix()}")
    await HuntStorage(hunt_engine).create_table()
    await PwnAgentStorage(hunt_engine).create_table()
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'agents.db').as_posix()}")
    agents = AgentsStorage(agents_engine)
    await agents.create_table()
    await agents.create_agent(
        ROLE, name="API Audit", system_prompt="You are a specialist.", model="fake/model-1", enabled=True
    )
    merged = {
        name: "allow"
        for name in (
            "trigger_scan",
            "replay_flow",
            "repeater_send",
            "search_flows",
            "ask_human",
            "finish_task",
        )
    }
    merged.update(modes or {})
    for tool, mode in merged.items():
        await agents.set_tool(ROLE, tool, mode)  # type: ignore[arg-type]
    hunt = HuntService(hunt_engine)
    service = PwnAgentService(hunt_engine)
    run_id = (await hunt.create_run()).item["id"]
    task_id = (
        (
            await service.create_task(
                run_id,
                title="Check the users endpoint",
                role=ROLE,
                created_by="agent:orchestrator",
                host=IN_SCOPE_HOST,
                question="Is /api/users reachable without auth?",
                budget=budget,
            )
        )
        .item["id"]
    )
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
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(canary_module, "_registry", canary_module.CanaryRegistry())

    async def factory(**kwargs) -> _Env:
        env = await _make_env(tmp_path, **kwargs)
        created.append(env)
        return env

    yield factory
    for env in created:
        await env.dispose()
    monkeypatch.undo()


def _handler(recorder, name):
    async def handler(ctx: ToolContext, args: BaseModel) -> ToolResult:
        recorder.append((name, ctx, args))
        return ToolResult(ok=True, content=f"{name} ok")

    return handler


def _registry(env: _Env) -> dict[str, ToolDefinition]:
    return {
        "search_flows": ToolDefinition(
            name="search_flows", description="Search flows.", tool_class="local",
            args_model=_UrlArgs, handler=_handler(env.recorder, "search_flows"),
        ),
        "trigger_scan": ToolDefinition(
            name="trigger_scan", description="Scan a URL.", tool_class="request",
            args_model=TriggerScanArgs, handler=_handler(env.recorder, "trigger_scan"),
            targets=trigger_scan_targets,
        ),
        "replay_flow": ToolDefinition(
            name="replay_flow", description="Replay a flow.", tool_class="request",
            args_model=ReplayFlowArgs, handler=_handler(env.recorder, "replay_flow"),
            targets=replay_flow_targets,
            server_judged="Replays a stored flow: the destination is the server's",
        ),
        "repeater_send": ToolDefinition(
            name="repeater_send", description="Send a raw request.", tool_class="request",
            args_model=RepeaterSendArgs, handler=_handler(env.recorder, "repeater_send"),
            targets=repeater_send_targets,
        ),
        "ask_human": ToolDefinition(
            name="ask_human", description="Ask a person.", tool_class="local", args_model=AskHumanArgs,
        ),
        "finish_task": ToolDefinition(
            name="finish_task", description="Close the task.", tool_class="local",
            args_model=FinishTaskArgs,
        ),
    }


def _scope(*, enabled: bool = True, in_scope: list[str] | None = None, out_of_scope: list[str] | None = None):
    return ScopeConfig(
        {
            "enabled": enabled,
            "in_scope": [IN_SCOPE_HOST] if in_scope is None else in_scope,
            "out_of_scope": out_of_scope or [],
        }
    )


def _loop(
    env: _Env,
    fake: FakeLLMClient,
    *,
    scope,
    dns_domain: str = DNS_DOMAIN,
    registry=None,
    limits: LoopLimits | None = None,
):
    async def on_scope_refused(refusal: ScopeRefusal) -> None:
        env.refusals.append(refusal)

    return SpecialistLoop(
        service=env.service,
        agents=env.agents,
        get_scope=lambda: scope() if callable(scope) else scope,
        llm=fake,
        registry=registry if registry is not None else _registry(env),
        limits=limits if limits is not None else LoopLimits(),
        get_dns_domain=lambda: dns_domain,
        on_scope_refused=on_scope_refused,
        llm_settings=_test_llm_settings(),
    )


def _test_llm_settings():
    """``[ai]`` settings that route the fixture's ``fake/model-1`` pin through the
    OpenAI-compatible service (D1 row 4: unknown prefix + own base_url + prefixed
    ids -> openai with the full id). The ``FakeLLMClient`` never talks to the
    network, so the base_url is a placeholder.
    """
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
        ollama=ProviderSettings(model="llama3.2"),
    )


def _call(cid: str, name: str, arguments: dict) -> LLMToolCall:
    return LLMToolCall(id=cid, name=name, arguments=arguments)


def _resp(*, calls=(), cost=None, model="fake-1"):
    return LLMResponse(text="", provider="fake", model=model, tool_calls=list(calls), cost_usd=cost)


def _finish(cid="c_finish", status="clean", summary="nothing found"):
    return _call(
        cid,
        "finish_task",
        {"status": status, "summary": summary, "evidence": [], "requests": []},
    )


def _tool_messages(messages):
    return {m.tool_call_id: m for m in messages if m.role == "tool" and m.tool_call_id}


def _executed(env: _Env) -> list[str]:
    return [name for name, _ctx, _args in env.recorder]


# ── ToolDefinition contract (design D0) ──────────────────────────────────────


class TestToolDefinitionTargetsOrServerJudged:
    def test_a_request_tool_with_neither_targets_nor_server_judged_is_refused(self):
        with pytest.raises(ValueError, match="trigger_scan"):
            ToolDefinition(
                name="trigger_scan",
                description="Scan a URL.",
                tool_class="request",
                args_model=_UrlArgs,
                handler=None,
            )

    def test_a_request_tool_with_blank_server_judged_is_refused(self):
        with pytest.raises(ValueError, match="replay_flow"):
            ToolDefinition(
                name="replay_flow",
                description="Replay.",
                tool_class="request",
                args_model=ReplayFlowArgs,
                server_judged="   ",
            )

    def test_a_request_tool_with_targets_only_builds(self):
        definition = ToolDefinition(
            name="trigger_scan",
            description="Scan a URL.",
            tool_class="request",
            args_model=_UrlArgs,
            targets=lambda model: (RequestTarget(url=model.url),),
        )
        assert (definition.targets is not None, definition.server_judged) == (True, None)

    def test_a_request_tool_with_both_targets_and_server_judged_builds(self):
        definition = ToolDefinition(
            name="replay_flow",
            description="Replay.",
            tool_class="request",
            args_model=ReplayFlowArgs,
            targets=replay_flow_targets,
            server_judged="Replays a stored flow: the destination is the server's",
        )
        assert (definition.targets is not None, definition.server_judged) == (
            True,
            "Replays a stored flow: the destination is the server's",
        )

    def test_a_local_tool_must_not_declare_targets(self):
        with pytest.raises(ValueError, match="search_flows"):
            ToolDefinition(
                name="search_flows",
                description="Search flows.",
                tool_class="local",
                args_model=_UrlArgs,
                targets=lambda model: (RequestTarget(url=model.url),),
            )

    def test_a_local_tool_must_not_declare_server_judged(self):
        with pytest.raises(ValueError, match="search_flows"):
            ToolDefinition(
                name="search_flows",
                description="Search flows.",
                tool_class="local",
                args_model=_UrlArgs,
                server_judged="only the server knows",
            )


class TestRealRegistryBuilds:
    def test_every_request_tool_of_the_real_registry_declares_its_scope(self):
        from pwnproxy.services.pwnagent.tools import build_tool_registry

        registry = build_tool_registry(object())  # type: ignore[arg-type]
        request_tools = {
            name for name, definition in registry.items() if definition.tool_class == "request"
        }
        assert request_tools == {
            "trigger_scan",
            "replay_flow",
            "repeater_send",
            "run_cartographer",
            "plugin_action",
        }
        declared: dict[str, tuple[bool, bool]] = {}
        for name in sorted(request_tools):
            definition = registry[name]
            declared[name] = (
                definition.targets is not None,
                bool((definition.server_judged or "").strip()),
            )
        # The loop can read a URL: trigger_scan, replay_flow (when url is given)
        # and repeater_send. The two opaque ones only the server can judge.
        assert declared == {
            "plugin_action": (False, True),
            "repeater_send": (True, False),
            "replay_flow": (True, True),
            "run_cartographer": (False, True),
            "trigger_scan": (True, False),
        }


# ── the real extractors of tools.py (exact tuples) ───────────────────────────


class TestRealTargetExtractors:
    """The three target extractors of ``tools.py`` give exact tuples.

    Direct assertions against the real ``Args`` models, so a regression in
    ``tools.py`` (a dropped header, a changed URL derivation) fails here even
    if the loop tests keep passing with their own definitions.
    """

    def test_trigger_scan_without_headers_yields_only_the_url(self):
        args = TriggerScanArgs(url=f"https://{IN_SCOPE_HOST}/a")
        assert trigger_scan_targets(args) == (RequestTarget(url=f"https://{IN_SCOPE_HOST}/a"),)

    def test_trigger_scan_judges_every_host_key_whatever_its_casing(self):
        url = f"https://{IN_SCOPE_HOST}/a"
        args = TriggerScanArgs(url=url, headers={"Host": "a.example", "hOsT": "b.example"})
        assert trigger_scan_targets(args) == (
            RequestTarget(url=url),
            RequestTarget(url=url, host_header="a.example"),
            RequestTarget(url=url, host_header="b.example"),
        )

    def test_trigger_scan_drops_blank_host_values(self):
        url = f"https://{IN_SCOPE_HOST}/a"
        args = TriggerScanArgs(url=url, headers={"Host": "   ", "X-Trace": "1"})
        assert trigger_scan_targets(args) == (RequestTarget(url=url),)

    def test_replay_flow_without_url_yields_nothing(self):
        # ``flow_id`` is all the call carries: the destination is stored and
        # only the server knows it.
        args = ReplayFlowArgs(flow_id=7)
        assert replay_flow_targets(args) == ()

    def test_replay_flow_with_url_and_host_override_judges_the_override(self):
        url = f"https://{IN_SCOPE_HOST}/a"
        args = ReplayFlowArgs(flow_id=7, url=url, header_overrides={"Host": OUT_HOST})
        assert replay_flow_targets(args) == (
            RequestTarget(url=url),
            RequestTarget(url=url, host_header=OUT_HOST),
        )

    def test_replay_flow_drops_a_removed_header_override(self):
        # A ``None`` override removes the header: it names no host.
        url = f"https://{IN_SCOPE_HOST}/a"
        args = ReplayFlowArgs(flow_id=7, url=url, header_overrides={"Host": None})
        assert replay_flow_targets(args) == (RequestTarget(url=url),)

    def test_repeater_send_origin_form_derives_url_and_host_from_the_header(self):
        args = RepeaterSendArgs(
            raw_request=f"GET /a HTTP/1.1\r\nHost: {OUT_HOST}\r\n\r\n"
        )
        assert repeater_send_targets(args) == (
            RequestTarget(url=f"http://{OUT_HOST}/a"),
            RequestTarget(url=f"http://{OUT_HOST}/a", host_header=OUT_HOST),
        )

    def test_repeater_send_absolute_form_keeps_the_url_and_judges_a_foreign_host(self):
        args = RepeaterSendArgs(
            raw_request=f"GET http://{IN_SCOPE_HOST}/a HTTP/1.1\r\nHost: {OUT_HOST}\r\n\r\n"
        )
        assert repeater_send_targets(args) == (
            RequestTarget(url=f"http://{IN_SCOPE_HOST}/a"),
            RequestTarget(url=f"http://{IN_SCOPE_HOST}/a", host_header=OUT_HOST),
        )

    def test_repeater_send_unreadable_request_raises_value_error(self):
        with pytest.raises(ValueError, match="Invalid request line"):
            repeater_send_targets(RepeaterSendArgs(raw_request="garbage"))


# ── trigger_scan: url and Host, case-insensitively ───────────────────────────


class TestTriggerScanTargets:
    @pytest.mark.asyncio
    async def test_an_in_scope_url_is_allowed_and_executes(self, make_env):
        env = await make_env()
        fake = FakeLLMClient(
            [
                _resp(calls=[_call("c1", "trigger_scan", {"url": f"https://{IN_SCOPE_HOST}/a"})]),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, scope=_scope()).run(env.task_id)
        assert result.outcome is LoopOutcome.DONE
        assert _executed(env) == ["trigger_scan"]
        assert env.refusals == []

    @pytest.mark.asyncio
    async def test_an_out_of_scope_url_is_refused_before_execution(self, make_env):
        env = await make_env()
        url = f"https://{OUT_HOST}/a"
        fake = FakeLLMClient(
            [
                _resp(calls=[_call("c1", "trigger_scan", {"url": url})]),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, scope=_scope()).run(env.task_id)
        assert result.outcome is LoopOutcome.DONE
        assert result.request_calls == 0
        assert _executed(env) == []
        sent = _tool_messages(fake.calls[1].messages)["c1"].content
        assert sent == f"error: scope gate refused trigger_scan: {OUT_OF_SCOPE_MSG.format(url=url)}"

    @pytest.mark.asyncio
    async def test_a_foreign_host_header_is_refused_even_when_the_url_is_in_scope(self, make_env):
        env = await make_env()
        url = f"https://{IN_SCOPE_HOST}/a"
        fake = FakeLLMClient(
            [
                _resp(
                    calls=[
                        _call(
                            "c1",
                            "trigger_scan",
                            {"url": url, "headers": {"Host": OUT_HOST}},
                        )
                    ]
                ),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, scope=_scope()).run(env.task_id)
        assert result.outcome is LoopOutcome.DONE
        assert _executed(env) == []
        sent = _tool_messages(fake.calls[1].messages)["c1"].content
        assert sent == f"error: scope gate refused trigger_scan: {OUT_OF_SCOPE_MSG.format(url=OUT_HOST)}"

    @pytest.mark.asyncio
    async def test_a_host_header_in_any_casing_is_judged(self, make_env):
        env = await make_env()
        url = f"https://{IN_SCOPE_HOST}/a"
        fake = FakeLLMClient(
            [
                _resp(
                    calls=[
                        _call("c1", "trigger_scan", {"url": url, "headers": {"hOsT": OUT_HOST}})
                    ]
                ),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, scope=_scope()).run(env.task_id)
        assert result.outcome is LoopOutcome.DONE
        assert _executed(env) == []
        sent = _tool_messages(fake.calls[1].messages)["c1"].content
        assert sent == f"error: scope gate refused trigger_scan: {OUT_OF_SCOPE_MSG.format(url=OUT_HOST)}"

    @pytest.mark.asyncio
    async def test_scope_off_refuses_an_in_scope_url(self, make_env):
        env = await make_env()
        fake = FakeLLMClient(
            [
                _resp(calls=[_call("c1", "trigger_scan", {"url": f"https://{IN_SCOPE_HOST}/a"})]),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, scope=_scope(enabled=False)).run(env.task_id)
        assert result.outcome is LoopOutcome.DONE
        assert _executed(env) == []
        sent = _tool_messages(fake.calls[1].messages)["c1"].content
        assert sent == f"error: scope gate refused trigger_scan: {SCOPE_OFF_MSG}"

    @pytest.mark.asyncio
    async def test_scope_without_rules_refuses(self, make_env):
        env = await make_env()
        fake = FakeLLMClient(
            [
                _resp(calls=[_call("c1", "trigger_scan", {"url": f"https://{IN_SCOPE_HOST}/a"})]),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, scope=_scope(in_scope=[])).run(env.task_id)
        assert result.outcome is LoopOutcome.DONE
        assert _executed(env) == []
        sent = _tool_messages(fake.calls[1].messages)["c1"].content
        assert sent == f"error: scope gate refused trigger_scan: {NO_RULES_MSG}"


# ── live DNS canary exception ────────────────────────────────────────────────


class TestCanaryException:
    @pytest.mark.asyncio
    async def test_a_live_canary_host_is_allowed(self, make_env):
        env = await make_env()
        canary = canary_module.get_registry().create("pwnagent:run:task", ttl_s=60.0)
        host = f"{canary.token}.{DNS_DOMAIN}"
        fake = FakeLLMClient(
            [
                _resp(
                    calls=[
                        _call(
                            "c1",
                            "trigger_scan",
                            {"url": f"https://{IN_SCOPE_HOST}/a", "headers": {"Host": host}},
                        )
                    ]
                ),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, scope=_scope()).run(env.task_id)
        assert result.outcome is LoopOutcome.DONE
        assert _executed(env) == ["trigger_scan"]
        assert env.refusals == []

    @pytest.mark.asyncio
    async def test_an_expired_canary_host_is_refused(self, make_env):
        env = await make_env()
        canary = canary_module.get_registry().create("pwnagent:run:task", ttl_s=60.0)
        canary.created_at = time.time() - 61
        host = f"{canary.token}.{DNS_DOMAIN}"
        fake = FakeLLMClient(
            [
                _resp(
                    calls=[
                        _call(
                            "c1",
                            "trigger_scan",
                            {"url": f"https://{IN_SCOPE_HOST}/a", "headers": {"Host": host}},
                        )
                    ]
                ),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, scope=_scope()).run(env.task_id)
        assert result.outcome is LoopOutcome.DONE
        assert _executed(env) == []
        sent = _tool_messages(fake.calls[1].messages)["c1"].content
        assert sent == f"error: scope gate refused trigger_scan: {OUT_OF_SCOPE_MSG.format(url=host)}"
        assert env.refusals == [
            ScopeRefusal(
                task_id=env.task_id, role=ROLE, tool="trigger_scan", host=host, reason="out_of_scope"
            )
        ]


# ── allow vs ask: refusal never expenses nor pauses ──────────────────────────


class TestRefusalDoesNotSpendOrAsk:
    @pytest.mark.asyncio
    async def test_allow_mode_refuses_without_calling_the_handler(self, make_env):
        env = await make_env()
        url = f"https://{OUT_HOST}/a"
        fake = FakeLLMClient(
            [
                _resp(calls=[_call("c1", "trigger_scan", {"url": url})]),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, scope=_scope()).run(env.task_id)
        assert result.outcome is LoopOutcome.DONE
        assert result.request_calls == 0
        assert _executed(env) == []
        assert env.refusals == [
            ScopeRefusal(
                task_id=env.task_id, role=ROLE, tool="trigger_scan", host=OUT_HOST, reason="out_of_scope"
            )
        ]

    @pytest.mark.asyncio
    async def test_ask_mode_refusal_is_not_an_approval_pause(self, make_env):
        env = await make_env(modes={"trigger_scan": "ask"})
        url = f"https://{OUT_HOST}/a"
        fake = FakeLLMClient(
            [
                _resp(calls=[_call("c1", "trigger_scan", {"url": url})]),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, scope=_scope()).run(env.task_id)
        assert result == LoopResult(
            outcome=LoopOutcome.DONE,
            status="clean",
            summary="nothing found",
            steps=2,
            request_calls=0,
            cost_unknown_calls=2,
            model="fake-1",
        )
        assert _executed(env) == []
        saved = await env.stored_state()
        assert saved["pending"] is None
        approvals = await env.hunt.list_approvals(run_id=env.run_id)
        assert approvals.item["approvals"] == []
        # The refusal answered the model and the loop kept going (step 2 finished).
        sent = _tool_messages(fake.calls[1].messages)["c1"].content
        assert sent == f"error: scope gate refused trigger_scan: {OUT_OF_SCOPE_MSG.format(url=url)}"

    @pytest.mark.asyncio
    async def test_budget_exhausted_still_yields_the_scope_message_for_an_out_of_scope_url(self, make_env):
        url = f"https://{OUT_HOST}/a"
        env = await make_env(budget=1)
        fake = FakeLLMClient(
            [
                _resp(calls=[_call("c1", "trigger_scan", {"url": f"https://{IN_SCOPE_HOST}/a"})]),
                _resp(calls=[_call("c2", "trigger_scan", {"url": url})]),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, scope=_scope()).run(env.task_id)
        assert result == LoopResult(
            outcome=LoopOutcome.DONE,
            status="clean",
            summary="nothing found",
            steps=3,
            request_calls=1,
            cost_unknown_calls=3,
            model="fake-1",
        )
        sent = _tool_messages(fake.calls[2].messages)["c2"].content
        assert sent == f"error: scope gate refused trigger_scan: {OUT_OF_SCOPE_MSG.format(url=url)}"
        # The budget was not charged for the refused call.
        assert env.refusals == [
            ScopeRefusal(
                task_id=env.task_id, role=ROLE, tool="trigger_scan", host=OUT_HOST, reason="out_of_scope"
            )
        ]

    @pytest.mark.asyncio
    async def test_other_calls_of_the_same_step_keep_their_course(self, make_env):
        env = await make_env()
        url = f"https://{OUT_HOST}/a"
        fake = FakeLLMClient(
            [
                _resp(
                    calls=[
                        _call("c1", "trigger_scan", {"url": url}),
                        _call("c2", "search_flows", {"url": f"https://{IN_SCOPE_HOST}/flows"}),
                    ]
                ),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, scope=_scope()).run(env.task_id)
        assert result.outcome is LoopOutcome.DONE
        assert _executed(env) == ["search_flows"]
        assert result.request_calls == 0
        sent = _tool_messages(fake.calls[1].messages)
        assert sent["c1"].content.startswith("error: scope gate refused trigger_scan: ")
        assert sent["c2"].content == '<tool_output tool="search_flows">\nsearch_flows ok\n</tool_output>'


# ── replay_flow: url when given, server_judged when not ──────────────────────


class TestReplayFlowTargets:
    @pytest.mark.asyncio
    async def test_replay_flow_with_an_out_of_scope_url_is_refused(self, make_env):
        env = await make_env()
        url = f"https://{OUT_HOST}/a"
        fake = FakeLLMClient(
            [
                _resp(calls=[_call("c1", "replay_flow", {"flow_id": 7, "url": url})]),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, scope=_scope()).run(env.task_id)
        assert result.outcome is LoopOutcome.DONE
        assert _executed(env) == []
        sent = _tool_messages(fake.calls[1].messages)["c1"].content
        assert sent == f"error: scope gate refused replay_flow: {OUT_OF_SCOPE_MSG.format(url=url)}"

    @pytest.mark.asyncio
    async def test_replay_flow_without_url_is_server_judged_and_executes(self, make_env):
        env = await make_env()
        fake = FakeLLMClient(
            [
                _resp(calls=[_call("c1", "replay_flow", {"flow_id": 7})]),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, scope=_scope()).run(env.task_id)
        assert result.outcome is LoopOutcome.DONE
        assert _executed(env) == ["replay_flow"]
        assert env.refusals == []

    @pytest.mark.asyncio
    async def test_replay_flow_with_a_foreign_host_override_is_refused(self, make_env):
        env = await make_env()
        url = f"https://{IN_SCOPE_HOST}/a"
        fake = FakeLLMClient(
            [
                _resp(
                    calls=[
                        _call(
                            "c1",
                            "replay_flow",
                            {"flow_id": 7, "url": url, "header_overrides": {"Host": OUT_HOST}},
                        )
                    ]
                ),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, scope=_scope()).run(env.task_id)
        assert result.outcome is LoopOutcome.DONE
        assert _executed(env) == []
        sent = _tool_messages(fake.calls[1].messages)["c1"].content
        assert sent == f"error: scope gate refused replay_flow: {OUT_OF_SCOPE_MSG.format(url=OUT_HOST)}"


# ── repeater_send: absolute-form target with a foreign Host ──────────────────


class TestRepeaterSendTargets:
    @pytest.mark.asyncio
    async def test_absolute_form_with_a_foreign_host_is_refused_and_not_sent(self, make_env):
        env = await make_env()
        raw = f"GET http://{IN_SCOPE_HOST}/a HTTP/1.1\r\nHost: {OUT_HOST}\r\n\r\n"
        fake = FakeLLMClient(
            [
                _resp(calls=[_call("c1", "repeater_send", {"raw_request": raw})]),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, scope=_scope()).run(env.task_id)
        assert result.outcome is LoopOutcome.DONE
        assert _executed(env) == []
        sent = _tool_messages(fake.calls[1].messages)["c1"].content
        assert sent == (
            f"error: scope gate refused repeater_send: {OUT_OF_SCOPE_MSG.format(url=OUT_HOST)}"
        )
        assert env.refusals == [
            ScopeRefusal(
                task_id=env.task_id, role=ROLE, tool="repeater_send", host=OUT_HOST, reason="out_of_scope"
            )
        ]

    @pytest.mark.asyncio
    async def test_origin_form_in_scope_is_allowed_and_executes(self, make_env):
        env = await make_env()
        raw = f"GET /a HTTP/1.1\r\nHost: {IN_SCOPE_HOST}\r\n\r\n"
        fake = FakeLLMClient(
            [
                _resp(calls=[_call("c1", "repeater_send", {"raw_request": raw})]),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, scope=_scope()).run(env.task_id)
        assert result.outcome is LoopOutcome.DONE
        assert _executed(env) == ["repeater_send"]
        assert env.refusals == []

    @pytest.mark.asyncio
    async def test_an_unreadable_raw_request_is_refused_with_invalid_target(self, make_env):
        env = await make_env()
        fake = FakeLLMClient(
            [
                _resp(calls=[_call("c1", "repeater_send", {"raw_request": "garbage"})]),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, scope=_scope()).run(env.task_id)
        assert result.outcome is LoopOutcome.DONE
        assert _executed(env) == []
        sent = _tool_messages(fake.calls[1].messages)["c1"].content
        assert sent == (
            "error: scope gate refused repeater_send: could not read the target of this call "
            "(Invalid request line: garbage)"
        )
        assert env.refusals == [
            ScopeRefusal(
                task_id=env.task_id, role=ROLE, tool="repeater_send", host="", reason="invalid_target"
            )
        ]


# ── fails closed: an unreadable target never runs ────────────────────────────


class TestExtractorFailureFailsClosed:
    @pytest.mark.asyncio
    async def test_an_extractor_that_raises_refuses_the_call(self, make_env):
        env = await make_env()

        def broken_targets(model: BaseModel) -> tuple[RequestTarget, ...]:
            raise ValueError("Empty raw request")

        registry = _registry(env)
        registry["trigger_scan"] = ToolDefinition(
            name="trigger_scan", description="Scan a URL.", tool_class="request",
            args_model=_UrlArgs, handler=_handler(env.recorder, "trigger_scan"),
            targets=broken_targets,
        )
        fake = FakeLLMClient(
            [
                _resp(calls=[_call("c1", "trigger_scan", {"url": f"https://{IN_SCOPE_HOST}/a"})]),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, scope=_scope(), registry=registry).run(env.task_id)
        assert result.outcome is LoopOutcome.DONE
        assert _executed(env) == []
        sent = _tool_messages(fake.calls[1].messages)["c1"].content
        assert sent.startswith("error: scope gate refused trigger_scan: could not read the target")
        assert "Empty raw request" in sent
        assert env.refusals == [
            ScopeRefusal(
                task_id=env.task_id, role=ROLE, tool="trigger_scan", host="", reason="invalid_target"
            )
        ]


# ── scope changes mid-task, resume, remaining calls ──────────────────────────


class TestLiveScopeAndResume:
    @pytest.mark.asyncio
    async def test_host_excluded_mid_task_is_refused_on_the_next_step(self, make_env):
        env = await make_env()
        holder = {"scope": _scope()}
        fake = FakeLLMClient(
            [
                _resp(calls=[_call("c1", "trigger_scan", {"url": f"https://{IN_SCOPE_HOST}/a"})]),
                _resp(calls=[_call("c2", "trigger_scan", {"url": f"https://{IN_SCOPE_HOST}/b"})]),
                _resp(calls=[_finish()]),
            ]
        )

        # First step runs in scope; between steps the scope excludes the host
        # (the scope reader is called live on every check, never cached).
        loop = _loop(env, fake, scope=lambda: holder["scope"])
        original_check = loop._check_scope

        calls = {"n": 0}

        async def check_and_flip(definition, validated, task_id, role):
            result = await original_check(definition, validated, task_id, role)
            calls["n"] += 1
            if calls["n"] == 1:
                holder["scope"] = _scope(out_of_scope=[IN_SCOPE_HOST])
            return result

        loop._check_scope = check_and_flip  # type: ignore[method-assign]
        result = await loop.run(env.task_id)
        assert result.outcome is LoopOutcome.DONE
        assert _executed(env) == ["trigger_scan"]  # only the first step ran
        assert result.request_calls == 1
        sent = _tool_messages(fake.calls[2].messages)["c2"].content
        assert sent == (
            f"error: scope gate refused trigger_scan: {OUT_OF_SCOPE_MSG.format(url=f'https://{IN_SCOPE_HOST}/b')}"
        )

    @pytest.mark.asyncio
    async def test_approved_call_is_refused_when_the_host_was_excluded_while_it_waited(self, make_env):
        env = await make_env(modes={"trigger_scan": "ask"})
        holder = {"scope": _scope()}
        url = f"https://{IN_SCOPE_HOST}/a"
        fake1 = FakeLLMClient(
            [
                _resp(
                    calls=[
                        _call("c1", "trigger_scan", {"url": url}),
                        _call("c2", "search_flows", {"url": f"https://{IN_SCOPE_HOST}/flows"}),
                    ]
                )
            ]
        )
        first = await _loop(env, fake1, scope=lambda: holder["scope"]).run(env.task_id)
        assert first.outcome is LoopOutcome.NEEDS_APPROVAL
        assert first.pending_call == _call("c1", "trigger_scan", {"url": url})
        assert _executed(env) == []

        # The scope excludes the host while the approval waits.
        holder["scope"] = _scope(out_of_scope=[IN_SCOPE_HOST])
        fake2 = FakeLLMClient([_resp(calls=[_finish()])])
        result = await _loop(env, fake2, scope=lambda: holder["scope"]).run(
            env.task_id, resume=ResumeInput(kind="approved")
        )
        assert result.outcome is LoopOutcome.DONE
        assert _executed(env) == ["search_flows"]  # c1 refused; c2 (local) still ran
        assert result.request_calls == 0
        sent = _tool_messages(fake2.calls[0].messages)
        assert sent["c1"].content == (
            f"error: scope gate refused trigger_scan: {OUT_OF_SCOPE_MSG.format(url=url)}"
        )
        assert env.refusals == [
            ScopeRefusal(
                task_id=env.task_id, role=ROLE, tool="trigger_scan", host=IN_SCOPE_HOST, reason="out_of_scope"
            )
        ]

    @pytest.mark.asyncio
    async def test_scope_off_after_approval_yields_scope_off_on_resume(self, make_env):
        env = await make_env(modes={"trigger_scan": "ask"})
        holder = {"scope": _scope()}
        fake1 = FakeLLMClient(
            [_resp(calls=[_call("c1", "trigger_scan", {"url": f"https://{IN_SCOPE_HOST}/a"})])]
        )
        first = await _loop(env, fake1, scope=lambda: holder["scope"]).run(env.task_id)
        assert first.outcome is LoopOutcome.NEEDS_APPROVAL

        holder["scope"] = _scope(enabled=False)
        fake2 = FakeLLMClient([_resp(calls=[_finish()])])
        result = await _loop(env, fake2, scope=lambda: holder["scope"]).run(
            env.task_id, resume=ResumeInput(kind="approved")
        )
        assert result.outcome is LoopOutcome.DONE
        assert _executed(env) == []
        sent = _tool_messages(fake2.calls[0].messages)["c1"].content
        assert sent == f"error: scope gate refused trigger_scan: {SCOPE_OFF_MSG}"
        assert [refusal.reason for refusal in env.refusals] == ["scope_off"]

    @pytest.mark.asyncio
    async def test_remaining_calls_after_a_pause_are_scope_checked(self, make_env):
        env = await make_env(modes={"trigger_scan": "ask"})
        # c1 approved (in scope); c2 is a remaining request call to an excluded host.
        fake1 = FakeLLMClient(
            [
                _resp(
                    calls=[
                        _call("c1", "trigger_scan", {"url": f"https://{IN_SCOPE_HOST}/a"}),
                        _call("c2", "trigger_scan", {"url": f"https://{OUT_HOST}/b"}),
                    ]
                )
            ]
        )
        first = await _loop(env, fake1, scope=_scope()).run(env.task_id)
        assert first.outcome is LoopOutcome.NEEDS_APPROVAL

        fake2 = FakeLLMClient([_resp(calls=[_finish()])])
        result = await _loop(env, fake2, scope=_scope()).run(
            env.task_id, resume=ResumeInput(kind="approved")
        )
        assert result.outcome is LoopOutcome.DONE
        assert _executed(env) == ["trigger_scan"]  # c1 ran; c2 refused
        assert result.request_calls == 1
        sent = _tool_messages(fake2.calls[0].messages)
        assert sent["c2"].content == (
            f"error: scope gate refused trigger_scan: {OUT_OF_SCOPE_MSG.format(url=f'https://{OUT_HOST}/b')}"
        )

    @pytest.mark.asyncio
    async def test_a_model_repeating_out_of_scope_calls_ends_partial_at_the_step_budget(self, make_env):
        env = await make_env()
        url = f"https://{OUT_HOST}/a"
        fake = FakeLLMClient(
            [_resp(calls=[_call(f"c{i}", "trigger_scan", {"url": url})]) for i in range(3)]
        )
        result = await _loop(env, fake, scope=_scope(), limits=LoopLimits(max_steps=3)).run(
            env.task_id
        )
        # Step 3 is the last allowed step: only finish_task is offered, so
        # the third call is never refused by the scope gate (budget spent).
        assert result.outcome is LoopOutcome.DONE
        assert result.status == "partial"
        assert result.steps == 3
        assert result.request_calls == 0
        assert result.cost_unknown_calls == 3
        assert result.model == "fake-1"
        assert _executed(env) == []
        assert len(env.refusals) == 2
        assert {refusal.reason for refusal in env.refusals} == {"out_of_scope"}
        saved = await env.service.get_task(env.task_id)
        c2 = [m for m in saved.item["agent_state"]["history"] if m.get("tool_call_id") == "c2"]
        assert [m["content"] for m in c2] == [
            "error: the step budget is spent; only finish_task is allowed"
        ]


# ── event wiring in turn.py against a real HuntService ───────────────────────


@pytest.mark.asyncio
async def test_turn_callback_records_one_error_event_with_the_exact_contract_values(tmp_path):
    """The callback ``turn.py`` hands to the loop, driven against a real ``HuntService``.

    ``HuntService.add_client_event`` is the real store: the test reads the
    stored event back and asserts the whole published shape (role mapped to
    hunt's vocabulary, bare refused host as ``target_host``, the four payload
    keys and ``request_count`` at 0 — nothing was sent).
    """
    from pwnproxy.services.pwnagent.orchestrator import OrchestratorDeps
    from pwnproxy.services.pwnagent.turn import _make_on_scope_refused

    base = tmp_path / "turn-env"
    base.mkdir(parents=True, exist_ok=True)
    engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'hunt.db').as_posix()}")
    try:
        await HuntStorage(engine).create_table()
        agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'agents.db').as_posix()}")
        try:
            agents = AgentsStorage(agents_engine)
            await agents.create_table()
            hunt = HuntService(engine)
            service = PwnAgentService(engine)
            run_id = (await hunt.create_run()).item["id"]
            deps = OrchestratorDeps(
                pwnagent=service,
                hunt=hunt,
                agents=agents,
                get_scope=lambda: _scope(),
            )
            callback = _make_on_scope_refused(deps, run_id)
            refusal = ScopeRefusal(
                task_id="task-1",
                role=ROLE,
                tool="trigger_scan",
                host=OUT_HOST,
                reason="out_of_scope",
            )
            await callback(refusal)
            events = (await hunt.list_events(run_id=run_id, limit=100)).item["events"]
            assert len(events) == 1
            event = events[0]
            assert event == {
                "id": event["id"],
                "run_id": run_id,
                "ts": event["ts"],
                "role": "checker",  # api-audit maps to the hunt client role 'checker'
                "event_type": "error",
                "target_host": OUT_HOST,
                "payload": {
                    "error": "scope_refused",
                    "tool": "trigger_scan",
                    "host": OUT_HOST,
                    "reason": "out_of_scope",
                },
                "model_used": None,
                "request_count": 0,
            }
        finally:
            await agents_engine.dispose()
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_a_failing_event_callback_never_turns_a_refusal_into_a_permit(make_env):
    env = await make_env()

    async def broken(refusal: ScopeRefusal) -> None:
        raise RuntimeError("db down")

    fake = FakeLLMClient(
        [
            _resp(calls=[_call("c1", "trigger_scan", {"url": f"https://{OUT_HOST}/a"})]),
            _resp(calls=[_finish()]),
        ]
    )
    loop = SpecialistLoop(
        service=env.service,
        agents=env.agents,
        get_scope=lambda: _scope(),
        llm=fake,
        registry=_registry(env),
        limits=LoopLimits(),
        get_dns_domain=lambda: DNS_DOMAIN,
        on_scope_refused=broken,
        llm_settings=_test_llm_settings(),
    )
    result = await loop.run(env.task_id)
    assert result.outcome is LoopOutcome.DONE
    assert _executed(env) == []
    assert result.request_calls == 0
    sent = _tool_messages(fake.calls[1].messages)["c1"].content
    assert sent == f"error: scope gate refused trigger_scan: {OUT_OF_SCOPE_MSG.format(url=f'https://{OUT_HOST}/a')}"
