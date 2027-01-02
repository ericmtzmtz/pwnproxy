"""Self-cleanup memory: the DELETE of a resource a run created needs no approval.

Real temporary SQLite for both stores (the session's ``hunt.db`` with the
``hunt_created_resources`` table, the global ``agents.db`` with the policies),
a scripted ``FakeLLMClient`` and a fake tool: no network, no real model,
never ``~/.pwnproxy`` (``tests/home_guard.py``, imported by ``conftest``,
redirects HOME/USERPROFILE/PWNPROXY_CONFIG_DIR before any product import).

The contract (Eric's rule), expected values written before running:

* a 2xx ``POST`` whose response carries an id (``Location`` last segment or a
  JSON ``id``) records that one resource;
* a ``DELETE`` whose resolved method is ``DELETE``, whose tool is
  ``replay_flow``/``repeater_send`` and whose URL is EXACTLY the recorded
  origin + ``<collection>/<id>`` runs without a pause and leaves one
  ``hunt_events`` row (``{"reason": "self_cleanup", "tool", "created_by_task"}``);
* the second ``DELETE`` of the same resource pauses again (one row, one use);
* an ``ask_person`` policy still pauses (and leaves the row for later), a
  ``deny`` still refuses;
* a different id, host, port or run, any query, an encoded path, a non-2xx or
  a non-POST never record and never match;
* two concurrent consumers: exactly one wins;
* closing the run deletes its rows.
"""

from __future__ import annotations

import asyncio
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
from pwnproxy.services.pwnagent import lifecycle
from pwnproxy.services.pwnagent.loop import (
    LoopLimits,
    LoopOutcome,
    SpecialistLoop,
)
from pwnproxy.services.pwnagent.orchestrator import OrchestratorDeps
from pwnproxy.services.pwnagent.permissions import (
    AgentPoliciesStorage,
    validate_policy,
)
from pwnproxy.services.pwnagent.self_cleanup import (
    CreatedResource,
    SelfCleanup,
    created_resource_id,
    list_created,
)
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.tool_contract import (
    RequestTarget,
    ToolContext,
    ToolDefinition,
    ToolResult,
)
from pwnproxy.services.pwnagent.turn import _make_on_self_cleanup
from pwnproxy.services.repeater.parser import parse_raw_request, resolve_request_url
from pwnproxy.services.session.manager import ScopeConfig

ROLE = "api-audit"
BASE = "https://shop.test/api/items"


class _MethodUrlArgs(BaseModel):
    """One call, one method, one URL (what the policy fold resolves)."""

    url: str = Field(min_length=1)
    method: str = Field(min_length=1)


class _RawArgs(BaseModel):
    """``repeater_send`` arguments: the method lives in the raw request line."""

    raw_request: str = Field(min_length=1)


def _raw(method: str, url: str) -> str:
    """A raw HTTP/1.1 request for *url* whose request line names *method*."""
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.port is not None:
        host = f"{host}:{parts.port}"
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    # Absolute-form request target so the scheme the URL carries survives the
    # Repeater's resolver (origin-form would fall back to http).
    lines = [f"{method} {parts.scheme}://{host}{target} HTTP/1.1"]
    if parts.scheme == "https":
        lines.append("X-Forwarded-Proto: https")
    lines.append(f"Host: {host}")
    return "\r\n".join(lines) + "\r\n\r\n"


@dataclass
class _Env:
    service: PwnAgentService
    hunt: HuntService
    agents: AgentsStorage
    policies: AgentPoliciesStorage
    engine: AsyncEngine
    run_id: str
    task_id: str
    recorder: list[tuple[str, str, str]] = field(default_factory=list)
    engines: tuple[AsyncEngine, ...] = ()

    async def dispose(self) -> None:
        for engine in self.engines:
            await engine.dispose()


async def _make_env(tmp_path, *, subdir: str) -> _Env:
    base = tmp_path / subdir
    base.mkdir(parents=True, exist_ok=True)
    hunt_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'hunt.db').as_posix()}")
    await HuntStorage(hunt_engine).create_table()
    await PwnAgentStorage(hunt_engine).create_table()
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'agents.db').as_posix()}")
    agents = AgentsStorage(agents_engine)
    await agents.create_table()
    await agents.create_agent(
        ROLE, name="API Audit", system_prompt="You are a specialist.", model="fake/model-1"
    )
    for tool, mode in (
        ("repeater_send", "ask"),
        ("replay_flow", "ask"),
        ("search_flows", "allow"),
        ("ask_human", "allow"),
        ("finish_task", "allow"),
    ):
        await agents.set_tool(ROLE, tool, mode)  # type: ignore[arg-type]
    policies = AgentPoliciesStorage(agents_engine)
    await policies.create_table()
    hunt = HuntService(hunt_engine)
    service = PwnAgentService(hunt_engine)
    run_id = (await hunt.create_run()).item["id"]
    task_id = (
        (
            await service.create_task(
                run_id,
                title="Create and clean up a note",
                role=ROLE,
                created_by="agent:orchestrator",
                host="shop.test",
                question="Does the notes endpoint allow an unauthenticated POST?",
                budget=5,
            )
        )
        .item["id"]
    )
    return _Env(
        service=service,
        hunt=hunt,
        agents=agents,
        policies=policies,
        engine=hunt_engine,
        run_id=run_id,
        task_id=task_id,
        engines=(hunt_engine, agents_engine),
    )


@pytest_asyncio.fixture
async def make_env(tmp_path):
    created: list[_Env] = []

    async def factory(**kwargs) -> _Env:
        subdir = kwargs.pop("subdir", f"env-{len(created)}")
        env = await _make_env(tmp_path, subdir=subdir, **kwargs)
        created.append(env)
        return env

    yield factory
    for env in created:
        await env.dispose()


def _handler(recorder, name):
    async def handler(ctx: ToolContext, args: BaseModel) -> ToolResult:
        raw = getattr(args, "raw_request", None)
        if raw:
            entry = (name, ctx.run_id, resolve_request_url(parse_raw_request(raw)))
        else:
            entry = (name, ctx.run_id, getattr(args, "url", ""))
        recorder.append(entry)
        return ToolResult(ok=True, content=f"{name} ok")

    return handler


def _registry(recorder) -> dict[str, ToolDefinition]:
    return {
        "search_flows": ToolDefinition(
            name="search_flows",
            description="Search flows.",
            tool_class="local",
            args_model=_MethodUrlArgs,
            handler=_handler(recorder, "search_flows"),
        ),
        "repeater_send": ToolDefinition(
            name="repeater_send",
            description="Send a request.",
            tool_class="request",
            args_model=_RawArgs,
            handler=_handler(recorder, "repeater_send"),
            targets=lambda model: (
                RequestTarget(
                    url=resolve_request_url(parse_raw_request(model.raw_request))
                ),
            ),
        ),
        "replay_flow": ToolDefinition(
            name="replay_flow",
            description="Replay a flow.",
            tool_class="request",
            args_model=_MethodUrlArgs,
            handler=_handler(recorder, "replay_flow"),
            targets=lambda model: (RequestTarget(url=model.url),),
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
        ollama=ProviderSettings(model="llama3.2"),
    )


def _loop(env: _Env, fake: FakeLLMClient, *, self_cleanup=None, registry=None):
    deps = OrchestratorDeps(
        pwnagent=env.service,
        hunt=env.hunt,
        agents=env.agents,
        get_scope=lambda: ScopeConfig(
            {"enabled": True, "in_scope": ["shop.test"], "out_of_scope": []}
        ),
    )

    async def _noop_hardened(_permission):
        return None

    return SpecialistLoop(
        service=env.service,
        agents=env.agents,
        get_scope=lambda: ScopeConfig(
            {"enabled": True, "in_scope": ["shop.test"], "out_of_scope": []}
        ),
        llm=fake,
        registry=registry if registry is not None else _registry(env.recorder),
        limits=LoopLimits(),
        get_policies=lambda: env.policies.list_policies(enabled_only=True),
        on_permission_hardened=_noop_hardened,
        on_self_cleanup=_make_on_self_cleanup(deps, env.run_id, ROLE),
        self_cleanup=(
            self_cleanup
            if self_cleanup is not None
            else SelfCleanup(lambda: env.engine)
        ),
        llm_settings=_test_llm_settings(),
    )


def _call(cid: str, name: str, arguments: dict) -> LLMToolCall:
    return LLMToolCall(id=cid, name=name, arguments=arguments)


def _resp(*calls: LLMToolCall) -> LLMResponse:
    return LLMResponse(text="", provider="fake", model="fake-1", tool_calls=list(calls))


def _finish(cid="c_finish") -> LLMToolCall:
    return _call(
        cid,
        "finish_task",
        {"status": "clean", "summary": "done", "evidence": [], "requests": []},
    )


def _delete(url: str, cid: str = "c_del") -> LLMToolCall:
    return _call(cid, "repeater_send", {"raw_request": _raw("DELETE", url)})


async def _events(env: _Env) -> list[dict]:
    change = await env.hunt.list_events(run_id=env.run_id, limit=1000)
    return list(change.item["events"])


@pytest.fixture(autouse=True)
def _clean_lifecycle():
    lifecycle.reset()
    yield
    lifecycle.reset()


# ── The pure id extraction ────────────────────────────────────────────────────


class TestCreatedResourceId:
    def test_location_last_segment_wins_over_body(self):
        assert (
            created_resource_id(
                headers={"Location": "/api/items/7"}, body={"id": 999}
            )
            == "7"
        )
        assert created_resource_id(headers={"location": "/api/items/7/?x=1"}, body=None) == "7"
        assert created_resource_id(headers=[("LOCATION", "http://h:80/a/b/9#f")], body=None) == "9"

    def test_nested_json_id(self):
        assert created_resource_id(headers={}, body={"data": {"id": 42}}) == "42"
        assert created_resource_id(headers={}, body='{"result":{"ID":"abc"}}') == "abc"
        assert created_resource_id(headers={}, body={"id": True}) is None
        assert created_resource_id(headers={}, body={"other": 1}) is None


# ── Recording ─────────────────────────────────────────────────────────────────


class TestRecord:
    @pytest.mark.asyncio
    async def test_post_201_with_location_records_one_row(self, make_env):
        env = await make_env(subdir="record")
        cleanup = SelfCleanup(lambda: env.engine)
        await cleanup.record(
            run_id=env.run_id,
            task_id=env.task_id,
            tool="repeater_send",
            method="POST",
            url=BASE,
            status=201,
            headers={"Location": "/api/items/7"},
            body=None,
        )
        assert await list_created(env.engine, env.run_id) == [
            CreatedResource(
                run_id=env.run_id,
                task_id=env.task_id,
                origin="https://shop.test:443",
                collection_path="/api/items",
                resource_id="7",
                source="repeater_send",
            )
        ]

    @pytest.mark.asyncio
    async def test_json_id_under_data_is_recorded(self, make_env):
        env = await make_env(subdir="record-json")
        cleanup = SelfCleanup(lambda: env.engine)
        await cleanup.record(
            run_id=env.run_id,
            task_id=env.task_id,
            tool="replay_flow",
            method="POST",
            url=BASE + "/",
            status=200,
            headers={},
            body={"data": {"id": 42}},
        )
        assert await list_created(env.engine) == [
            CreatedResource(
                run_id=env.run_id,
                task_id=env.task_id,
                origin="https://shop.test:443",
                collection_path="/api/items",
                resource_id="42",
                source="replay_flow",
            )
        ]

    @pytest.mark.asyncio
    async def test_post_400_and_get_record_nothing(self, make_env):
        env = await make_env(subdir="record-none")
        cleanup = SelfCleanup(lambda: env.engine)
        await cleanup.record(
            run_id=env.run_id,
            task_id=env.task_id,
            tool="repeater_send",
            method="POST",
            url=BASE,
            status=400,
            headers={"Location": "/api/items/7"},
            body=None,
        )
        await cleanup.record(
            run_id=env.run_id,
            task_id=env.task_id,
            tool="repeater_send",
            method="GET",
            url=BASE,
            status=201,
            headers={"Location": "/api/items/8"},
            body=None,
        )
        assert await list_created(env.engine) == []

    @pytest.mark.asyncio
    async def test_no_valid_id_records_nothing(self, make_env):
        env = await make_env(subdir="record-invalid")
        cleanup = SelfCleanup(lambda: env.engine)
        await cleanup.record(
            run_id=env.run_id,
            task_id=env.task_id,
            tool="repeater_send",
            method="POST",
            url=BASE,
            status=201,
            headers={"Location": "/api/items/a%2Fb"},
            body=None,
        )
        assert await list_created(env.engine) == []


# ── Consume: exact match, one use, atomic ─────────────────────────────────────


class TestConsume:
    @pytest.mark.asyncio
    async def test_exact_match_consumed_once(self, make_env):
        env = await make_env(subdir="consume")
        cleanup = SelfCleanup(lambda: env.engine)
        await cleanup.record(
            run_id=env.run_id,
            task_id=env.task_id,
            tool="repeater_send",
            method="POST",
            url=BASE,
            status=201,
            headers={"Location": "/api/items/7"},
            body=None,
        )
        first = await cleanup.consume(run_id=env.run_id, url=BASE + "/7")
        assert first == CreatedResource(
            run_id=env.run_id,
            task_id=env.task_id,
            origin="https://shop.test:443",
            collection_path="/api/items",
            resource_id="7",
            source="repeater_send",
        )
        assert await cleanup.consume(run_id=env.run_id, url=BASE + "/7") is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "run_id,url",
        [
            ("run-other", BASE + "/7"),
            (None, BASE + "/8"),
            (None, "https://other.test/api/items/7"),
            (None, "https://shop.test:8443/api/items/7"),
            (None, "http://shop.test/api/items/7"),
            (None, BASE + "/7?x=1"),
            (None, BASE + "/7#frag"),
            (None, BASE + "/%2e%2e/7"),
            (None, BASE + "/%37"),
            (None, BASE + "/7/extra"),
            (None, BASE + "/x/7"),
            (None, "/api/items/7"),
        ],
    )
    async def test_non_matching_targets_yield_none(self, make_env, run_id, url):
        env = await make_env(subdir="consume-miss")
        cleanup = SelfCleanup(lambda: env.engine)
        await cleanup.record(
            run_id=env.run_id,
            task_id=env.task_id,
            tool="repeater_send",
            method="POST",
            url=BASE,
            status=201,
            headers={"Location": "/api/items/7"},
            body=None,
        )
        target_run = run_id if run_id is not None else env.run_id
        assert await cleanup.consume(run_id=target_run, url=url) is None
        # The row is untouched by any miss: the exact target still wins.
        assert await cleanup.consume(run_id=env.run_id, url=BASE + "/7") is not None

    @pytest.mark.asyncio
    async def test_two_concurrent_consumers_exactly_one_wins(self, make_env):
        env = await make_env(subdir="consume-race")
        cleanup = SelfCleanup(lambda: env.engine)
        await cleanup.record(
            run_id=env.run_id,
            task_id=env.task_id,
            tool="repeater_send",
            method="POST",
            url=BASE,
            status=201,
            headers={"Location": "/api/items/7"},
            body=None,
        )
        results = await asyncio.gather(
            cleanup.consume(run_id=env.run_id, url=BASE + "/7"),
            cleanup.consume(run_id=env.run_id, url=BASE + "/7"),
            return_exceptions=True,
        )
        winners = [r for r in results if isinstance(r, CreatedResource)]
        assert len(winners) == 1
        assert [r for r in results if r is None] == [None]


# ── The loop: the approval-free DELETE ────────────────────────────────────────


class TestLoopApproval:
    @pytest.mark.asyncio
    async def test_created_delete_runs_without_pause_and_is_audited(self, make_env):
        env = await make_env(subdir="loop-basic")
        cleanup = SelfCleanup(lambda: env.engine)
        await cleanup.record(
            run_id=env.run_id,
            task_id=env.task_id,
            tool="repeater_send",
            method="POST",
            url=BASE,
            status=201,
            headers={"Location": "/api/items/7"},
            body=None,
        )
        fake = FakeLLMClient([_resp(_delete(BASE + "/7"), _finish())])
        result = await _loop(env, fake, self_cleanup=cleanup).run(env.task_id)
        assert result.outcome is LoopOutcome.DONE
        assert env.recorder == [("repeater_send", env.run_id, BASE + "/7")]
        assert await list_created(env.engine, env.run_id) == []
        audited = [
            e for e in (await _events(env)) if e.get("payload", {}).get("reason") == "self_cleanup"
        ]
        assert [e["payload"] for e in audited] == [
            {"reason": "self_cleanup", "tool": "repeater_send", "created_by_task": env.task_id}
        ]
        assert audited[0]["event_type"] == "progress"

    @pytest.mark.asyncio
    async def test_second_delete_of_the_same_resource_pauses(self, make_env):
        env = await make_env(subdir="loop-second")
        cleanup = SelfCleanup(lambda: env.engine)
        await cleanup.record(
            run_id=env.run_id,
            task_id=env.task_id,
            tool="repeater_send",
            method="POST",
            url=BASE,
            status=201,
            headers={"Location": "/api/items/7"},
            body=None,
        )
        fake = FakeLLMClient(
            [_resp(_delete(BASE + "/7", cid="c1"), _delete(BASE + "/7", cid="c2"), _finish())]
        )
        result = await _loop(env, fake, self_cleanup=cleanup).run(env.task_id)
        assert result.outcome is LoopOutcome.NEEDS_APPROVAL
        assert result.pending_approval is not None
        assert (result.pending_approval.method, result.pending_approval.url) == (
            "DELETE",
            BASE + "/7",
        )
        assert env.recorder == [("repeater_send", env.run_id, BASE + "/7")]

    @pytest.mark.asyncio
    async def test_ask_person_policy_still_pauses_and_keeps_the_row(self, make_env):
        env = await make_env(subdir="loop-person")
        cleanup = SelfCleanup(lambda: env.engine)
        await cleanup.record(
            run_id=env.run_id,
            task_id=env.task_id,
            tool="repeater_send",
            method="POST",
            url=BASE,
            status=201,
            headers={"Location": "/api/items/7"},
            body=None,
        )
        await env.policies.create_policy(
            validate_policy(tool="repeater_send", effect="ask_person", reason="a person decides")
        )
        fake = FakeLLMClient([_resp(_delete(BASE + "/7"), _finish())])
        result = await _loop(env, fake, self_cleanup=cleanup).run(env.task_id)
        assert result.outcome is LoopOutcome.NEEDS_APPROVAL
        assert result.pending_approval is not None
        assert result.pending_approval.requires_person is True
        assert env.recorder == []
        # The row was NOT consumed: the person's approval can still use it.
        assert await list_created(env.engine, env.run_id) == [
            CreatedResource(
                run_id=env.run_id,
                task_id=env.task_id,
                origin="https://shop.test:443",
                collection_path="/api/items",
                resource_id="7",
                source="repeater_send",
            )
        ]

    @pytest.mark.asyncio
    async def test_deny_policy_still_refuses_a_created_delete(self, make_env):
        env = await make_env(subdir="loop-deny")
        cleanup = SelfCleanup(lambda: env.engine)
        await cleanup.record(
            run_id=env.run_id,
            task_id=env.task_id,
            tool="repeater_send",
            method="POST",
            url=BASE,
            status=201,
            headers={"Location": "/api/items/7"},
            body=None,
        )
        await env.policies.create_policy(
            validate_policy(tool="repeater_send", effect="deny", reason="frozen endpoint")
        )
        fake = FakeLLMClient([_resp(_delete(BASE + "/7", cid="c1"), _finish())])
        result = await _loop(env, fake, self_cleanup=cleanup).run(env.task_id)
        assert result.outcome is LoopOutcome.DONE
        assert env.recorder == []
        # The denial reached the model as the tool answer for c1, and the
        # creation row was never consumed: a deny is decided before cleanup.
        state = (await env.service.get_task(env.task_id)).item["agent_state"]
        tool_answers = {
            str(m.get("content")): [t.get("name") for t in (m.get("tool_calls") or [])]
            for m in state["history"]
            if m["role"] == "tool"
        }
        assert tool_answers == {
            "error: repeater_send was denied: frozen endpoint": [],
            "task finished": [],
        }
        assert await list_created(env.engine, env.run_id) == [
            CreatedResource(
                run_id=env.run_id,
                task_id=env.task_id,
                origin="https://shop.test:443",
                collection_path="/api/items",
                resource_id="7",
                source="repeater_send",
            )
        ]

    @pytest.mark.asyncio
    async def test_other_id_does_not_skip_the_pause(self, make_env):
        env = await make_env(subdir="loop-other-id")
        cleanup = SelfCleanup(lambda: env.engine)
        await cleanup.record(
            run_id=env.run_id,
            task_id=env.task_id,
            tool="repeater_send",
            method="POST",
            url=BASE,
            status=201,
            headers={"Location": "/api/items/7"},
            body=None,
        )
        fake = FakeLLMClient([_resp(_delete(BASE + "/8"), _finish())])
        result = await _loop(env, fake, self_cleanup=cleanup).run(env.task_id)
        assert result.outcome is LoopOutcome.NEEDS_APPROVAL
        assert env.recorder == []


# ── Closing the run ───────────────────────────────────────────────────────────


class TestCloseRun:
    @pytest.mark.asyncio
    async def test_closing_the_run_deletes_its_rows(self, make_env):
        env = await make_env(subdir="close")
        cleanup = SelfCleanup(lambda: env.engine)
        await cleanup.record(
            run_id=env.run_id,
            task_id=env.task_id,
            tool="repeater_send",
            method="POST",
            url=BASE,
            status=201,
            headers={"Location": "/api/items/7"},
            body=None,
        )
        assert len(await list_created(env.engine, env.run_id)) == 1
        from pwnproxy.services.hunt import hooks as hunt_hooks
        from pwnproxy.services.pwnagent.hooks import register_pwnagent_hooks

        register_pwnagent_hooks(lambda: env.engine)
        try:
            await env.hunt.close_run(env.run_id, status="completed", summary="done")
        finally:
            for name in hunt_hooks.registered_names():
                hunt_hooks.unregister_run_hooks(name)
        assert await list_created(env.engine, env.run_id) == []
