"""Harness for ``test_pwnagent_scope_e2e.py`` (task 0.11).

A PwnAgent specialist is mounted over the **real** code of every layer:

* the real ``SpecialistLoop`` with the real tool registry
  (:func:`pwnproxy.services.pwnagent.tools.build_tool_registry`) whose handlers
  drive an :class:`~pwnproxy.services.pwnagent.api_client.InProcessAgentApi`
  against the real FastAPI ``app`` over ASGI, authenticated with a real
  ``agent``-scope token written to the temporary ``PWNPROXY_CONFIG_DIR``;
* the real REST gates of ``/scan``, ``/repeater/*``, ``/tasks``,
  ``/cartographer/run`` and ``/plugins/{name}/actions/{action}``;
* the real scanners, the real cartographer harvester and the real
  ``authorization-matrix`` plugin (loaded through a real ``PluginLoader``
  against the built-in catalog, with a real identity store in the temp
  config dir);
* the real ``ScopeConfig`` of the session, live-read by every layer.

Two counting loopback HTTP servers stand in for the in-scope and the
excluded host. The scope names the ``allowed`` port and not the ``excluded``
one (``ScopeConfig`` matches the full URL with ``fnmatch``), and both are
behind the ``127.0.0.1`` host name, so the only thing telling them apart is
the rule — exactly what a leak would break. No test touches the real network
or the user's ``~/.pwnproxy``; ``tests/home_guard.py`` already redirected
``HOME``/``USERPROFILE``/``PWNPROXY_CONFIG_DIR`` before any product import.

Nothing in this module patches a scope gate or a scope judgment: the tests
prove the production code, not a stand-in.

Same pattern as ``_scan_refresh_lab.py``/``_repeater_raw_fakes.py``: a plain
module imported relatively (``tests/`` is not a package), never a conftest.
"""

from __future__ import annotations

import asyncio
import http.server
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.ai.llm.models import LLMResponse, LLMToolCall
from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.plugins.core.config import config_dir, set_plugin_enabled
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.plugins.scanners.authorization_matrix import PLUGIN_NAME
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.cartographer.schemas import (
    CartographerRunSummary,
    EndpointEntry,
)
from pwnproxy.services.cartographer.storage import CartographerStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.api_client import InProcessAgentApi
from pwnproxy.services.pwnagent.loop import (
    LoopLimits,
    LoopResult,
    ScopeRefusal,
    SpecialistLoop,
)
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.tools import build_tool_registry
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.shared.db import Base as CoreBase
from pwnproxy.shared.db import FlowRecord
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.task_model import create_task_engine, init_task_db
from pwnproxy.transport.rest.app import app

#: The ``agent`` token of this harness (written to the temp config dir).
AGENT_TOKEN = "scope-e2e-agent-token-5b7d2e9c1f"

#: Role every specialist of this harness runs as. ``api-audit`` maps to the
#: hunt vocabulary role ``"checker"`` (``role_to_hunt_role``).
ROLE = "api-audit"

#: The host name both loopback labs share; the port is the only difference.
HOST = "127.0.0.1"

#: A second loopback name. ``judge_host_header`` compares the ``Host`` and the
#: URL by host name with the port dropped, so a ``Host`` of
#: ``127.0.0.1:<excluded-port>`` with a URL on ``127.0.0.1:<allowed-port>`` is
#: *not* a divergence at all; ``localhost`` is, and the scope only names the
#: numeric host.
OTHER_HOST = "localhost"

#: Exact target-policy sentence (``build_target_blocked_message``).
OUT_OF_SCOPE_MSG = "Out of scope: {url}. Add them to the scope or remove them."

#: Paths both labs answer.
PING_PATH = "/ping"
JS_PATH = "/app.js"
SHADOW_PATH = "/api/shadow"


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


# ── counting loopback labs ───────────────────────────────────────────────────


class _LabHandler(http.server.BaseHTTPRequestHandler):
    """Answers from the server's route table and records every request."""

    protocol_version = "HTTP/1.1"

    def _handle(self) -> None:
        self.server.received.append(  # type: ignore[attr-defined]
            (self.command, self.path, dict(self.headers.items()))
        )
        route = self.server.routes.get((self.command.upper(), self.path))  # type: ignore[attr-defined]
        if route is None:
            self.send_response(404, "Not Found")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        status, headers, body = route
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    do_GET = _handle  # noqa: N815
    do_POST = _handle  # noqa: N815
    do_HEAD = _handle  # noqa: N815
    do_OPTIONS = _handle  # noqa: N815

    def log_message(self, *args: object) -> None:
        """No per-request logging."""


class Lab:
    """One counting HTTP server on an ephemeral loopback port."""

    def __init__(self) -> None:
        self.routes: dict[tuple[str, str], tuple[int, dict[str, str], bytes]] = {}
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def route(
        self,
        method: str,
        path: str,
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
        body: bytes = b"ok",
    ) -> None:
        self.routes[(method.upper(), path)] = (status, dict(headers or {}), body)

    def __enter__(self) -> Lab:
        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
        self._server.received = []  # type: ignore[attr-defined]
        self._server.routes = self.routes  # type: ignore[attr-defined]
        # A short poll interval: ``shutdown()`` blocks until the loop polls, and
        # the default 0.5 s × two labs is a whole second per test.
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)

    @property
    def port(self) -> int:
        assert self._server is not None
        return int(self._server.server_address[1])

    @property
    def authority(self) -> str:
        return f"{HOST}:{self.port}"

    @property
    def foreign_authority(self) -> str:
        """A ``Host`` value naming this lab by a *different* host name."""
        return f"{OTHER_HOST}:{self.port}"

    @property
    def base(self) -> str:
        return f"http://{self.authority}"

    def url(self, path: str) -> str:
        return f"{self.base}{path}"

    @property
    def received(self) -> list[tuple[str, str, dict[str, str]]]:
        assert self._server is not None
        return self._server.received  # type: ignore[attr-defined]

    @property
    def paths(self) -> list[str]:
        return [path for _method, path, _headers in self.received]

    def count(self) -> int:
        return len(self.received)


# ── the session manager stand-in (live scope, real engines) ──────────────────


class SessionManagerView:
    """The surface the REST gates, the plugin reader and the cartographer read.

    Holds a real live ``ScopeConfig`` (``update_scope`` replaces it, exactly
    as ``SessionManager.update_scope`` does) and the real async engines of
    this test. Never a ``MagicMock``: a stand-in whose attributes answer
    truthy to everything would turn every verdict into a yes.
    """

    def __init__(
        self,
        *,
        scope: ScopeConfig,
        task_store: TaskStore,
        traffic_engine: Any,
        cartographer_engine: Any,
        scanner_engine: Any,
        session_path: Path,
    ) -> None:
        self._scope = scope
        self.task_store = task_store
        self._traffic_engine = traffic_engine
        self._cartographer_engine = cartographer_engine
        self._scanner_engine = scanner_engine
        self._session_path = session_path
        self.active_name = "scope-e2e"
        self.active_path = session_path
        self.proxy_config = None

    def get_scope(self) -> ScopeConfig:
        return self._scope

    @property
    def scope(self) -> ScopeConfig:  # ``_target_policy_scope`` reads this
        return self._scope

    def update_scope(self, scope: ScopeConfig) -> None:
        self._scope = scope

    @property
    def has_active_session(self) -> bool:
        return True

    def get_traffic_engine(self) -> Any:
        return self._traffic_engine

    def get_cartographer_engine(self) -> Any:
        return self._cartographer_engine

    def get_scanner_engine(self) -> Any:
        return self._scanner_engine


# ── the specialist environment (real loop, real API, real DBs) ───────────────


@dataclass
class SpecialistEnv:
    """Everything a test needs to run one scripted specialist task."""

    service: PwnAgentService
    hunt: HuntService
    agents: AgentsStorage
    run_id: str
    manager: SessionManagerView
    loader: PluginLoader
    task_store: TaskStore
    refusals: list[ScopeRefusal] = field(default_factory=list)
    engines: tuple[Any, ...] = ()

    async def make_task(self, *, host: str = HOST) -> str:
        created = await self.service.create_task(
            self.run_id,
            title="Scope gate e2e",
            role=ROLE,
            created_by="agent:orchestrator",
            host=host,
            question="Prove the specialist cannot leave the scope",
            budget=20,
        )
        return created.item["id"]

    def loop(self, fake: FakeLLMClient, *, task_id: str) -> SpecialistLoop:
        async def on_scope_refused(refusal: ScopeRefusal) -> None:
            self.refusals.append(refusal)
            # Same store as the production callback (``turn._make_on_scope_refused``).
            await self.hunt.add_client_event(
                self.run_id,
                role="checker",
                event_type="error",
                target_host=refusal.host or None,
                payload={
                    "error": "scope_refused",
                    "tool": refusal.tool,
                    "host": refusal.host,
                    "reason": refusal.reason,
                },
            )

        return SpecialistLoop(
            service=self.service,
            agents=self.agents,
            get_scope=lambda: self.manager.get_scope(),
            llm=fake,
            registry=build_tool_registry(
                InProcessAgentApi(app, token=lambda: AGENT_TOKEN, timeout_s=20.0)
            ),
            limits=LoopLimits(max_request_calls=10, max_steps=10),
            get_dns_domain=lambda: "oob.pwnproxy.local",
            on_scope_refused=on_scope_refused,
            llm_settings=_test_llm_settings(),
        )

    async def run(self, task_id: str, script: list[LLMResponse]) -> tuple[LoopResult, FakeLLMClient]:
        fake = FakeLLMClient(script)
        result = await self.loop(fake, task_id=task_id).run(task_id)
        return result, fake

    async def stored_events(self) -> list[dict]:
        change = await self.hunt.list_events(run_id=self.run_id, limit=1000)
        return change.item["events"]

    async def dispose(self) -> None:
        await self.loader.shutdown()
        for engine in self.engines:
            await engine.dispose()


def _call(cid: str, name: str, arguments: dict) -> LLMToolCall:
    return LLMToolCall(id=cid, name=name, arguments=arguments)


def resp(*calls: LLMToolCall) -> LLMResponse:
    """One model turn with *calls* and no text."""
    return LLMResponse(text="", provider="fake", model="fake-1", tool_calls=list(calls), cost_usd=None)


def finish(cid: str = "c_finish", summary: str = "done") -> LLMResponse:
    return resp(
        _call(cid, "finish_task", {"status": "clean", "summary": summary, "evidence": [], "requests": []})
    )


def tool_message(fake: FakeLLMClient, step: int, cid: str) -> str:
    """The content of the tool message *cid* of the *step*-th recorded call."""
    for message in fake.calls[step].messages:
        if message.role == "tool" and message.tool_call_id == cid:
            return message.content
    raise AssertionError(f"no tool message for {cid} in step {step}")


def refusal_sentence(tool: str, url: str) -> str:
    return f"error: scope gate refused {tool}: {OUT_OF_SCOPE_MSG.format(url=url)}"


def tool_result(fake: FakeLLMClient, step: int, cid: str) -> dict:
    """The JSON payload of a tool message whose content is ``<tool_output>`` JSON."""
    import json

    content = tool_message(fake, step, cid)
    opening = content.index("\n") + 1
    closing = content.rindex("\n</tool_output>")
    return json.loads(content[opening:closing])


async def _seed_traffic(
    engine: Any,
    *,
    flow_url: str,
    method: str = "GET",
    response_body: bytes = b"{}",
    response_headers: dict[str, str] | None = None,
) -> int:
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        record = FlowRecord(
            method=method,
            url=flow_url,
            request_headers={"host": HOST},
            request_body=None,
            status_code=200,
            response_headers=dict(response_headers or {"content-type": "application/json"}),
            response_body=response_body,
            response_body_truncated=False,
        )
        session.add(record)
        await session.commit()
        await session.refresh(record)
        return int(record.id)


async def _seed_map(
    engine: Any,
    *,
    run_id: str,
    session_id: str,
    endpoints: list[EndpointEntry],
) -> None:
    storage = CartographerStorage(engine)
    await storage.create_table()
    await storage.save_run(
        CartographerRunSummary(
            run_id=run_id,
            session_id=session_id,
            status="completed",
            started_at="2026-12-30T10:00:00+00:00",
        ),
        endpoints=endpoints,
        ghost_fields=[],
    )


def seed_identity(host: str, *, label: str = "ana") -> None:
    """Store one authenticated identity declaring *host* in the temp config dir."""
    from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
    from pwnproxy.plugins.scanners.authorization_matrix.identities.store import IdentityStore

    store = IdentityStore()
    try:
        store.add(
            TestIdentity(
                label=label,
                hosts=(host,),
                credential_headers={"Cookie": f"session={label}-e2e-secret"},
            )
        )
    finally:
        store.close()


async def seed_for_agent(tool: str, *, env: SpecialistEnv, lab: Lab, flow_url: str | None = None) -> int:
    """Seed the session data *tool* reads before its handler runs.

    ``replay_flow`` needs a captured flow (its id is returned); ``plugin_action``
    needs a mapped shadow route and one observed flow of the host so the probe
    can build its URL. Returns the flow id (0 when the tool reads none).
    """
    if tool == "plugin_action":
        # The map stores the bare hostname (``127.0.0.1``): the plugin looks up
        # the flows by URL hostname (port dropped, ``SessionReader``), and the
        # URL itself (with the port, from the flow) is what the identity must
        # declare (``hosts.py`` keys any non-default port into the host entry).
        flow_id = await _seed_traffic(
            env.manager.get_traffic_engine(), flow_url=flow_url or lab.url(SHADOW_PATH)
        )
        await _seed_map(
            env.manager.get_cartographer_engine(),
            run_id="map-1",
            session_id=env.manager.active_name,
            endpoints=[
                EndpointEntry(
                    kind="shadow",
                    method="GET",
                    host=HOST,
                    path_template=SHADOW_PATH,
                    risk="high",
                )
            ],
        )
        return flow_id
    if tool == "replay_flow" and flow_url is not None:
        return await _seed_traffic(env.manager.get_traffic_engine(), flow_url=flow_url)
    return 0


# ── building the environment ─────────────────────────────────────────────────

#: Tools every specialist of this harness may call without approval.
ALLOWED_TOOLS = (
    "trigger_scan",
    "replay_flow",
    "repeater_send",
    "run_cartographer",
    "plugin_action",
    "ask_human",
    "finish_task",
)

#: Plugins enabled for the specialist flows: the six scanners and the matrix.
ENABLED_PLUGINS = ("authorization-matrix",)


#: Config dirs whose activation table was already written (discovery is slow).
_ACTIVATION_WRITTEN: set[str] = set()


def set_plugins_enabled(names: tuple[str, ...] = ENABLED_PLUGINS) -> None:
    """Write the activation table of the temporary config dir (before loading)."""
    from pwnproxy.plugins.core.catalog import discover_plugins

    key = str(config_dir())
    if key in _ACTIVATION_WRITTEN:
        return
    for record in discover_plugins():
        set_plugin_enabled(record.name, record.name in names)
    _ACTIVATION_WRITTEN.add(key)


async def build_env(
    tmp_path: Path,
    *,
    allowed: Lab,
    profile: str = "default",
    scope: ScopeConfig | None = None,
) -> SpecialistEnv:
    """Build every real database and mount the app state for one test.

    ``allowed`` is the only host pattern in the default scope; the excluded
    lab (another port on the same 127.0.0.1) matches no rule.
    """
    base = tmp_path / profile
    base.mkdir(parents=True, exist_ok=True)
    hunt_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'hunt.db').as_posix()}")
    await HuntStorage(hunt_engine).create_table()
    await PwnAgentStorage(hunt_engine).create_table()
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'agents.db').as_posix()}")
    agents = AgentsStorage(agents_engine)
    await agents.create_table()
    await agents.create_agent(
        ROLE,
        name="API Audit",
        system_prompt="You are a specialist.",
        model="fake/model-1",
        enabled=True,
    )
    for tool in ALLOWED_TOOLS:
        await agents.set_tool(ROLE, tool, "allow")  # type: ignore[arg-type]

    traffic_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'traffic.db').as_posix()}")
    async with traffic_engine.begin() as conn:
        await conn.run_sync(CoreBase.metadata.create_all)
    cartographer_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(base / 'cartographer.db').as_posix()}"
    )
    await CartographerStorage(cartographer_engine).create_table()
    scanner_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'scanner.db').as_posix()}")
    async with scanner_engine.begin() as conn:
        await conn.run_sync(CoreBase.metadata.create_all)
    task_engine = create_task_engine(str(base))
    await init_task_db(task_engine)
    task_store = TaskStore(task_engine)
    await task_store.init()

    live_scope = scope if scope is not None else ScopeConfig(
        {"enabled": True, "in_scope": [allowed.authority], "out_of_scope": []}
    )
    manager = SessionManagerView(
        scope=live_scope,
        task_store=task_store,
        traffic_engine=traffic_engine,
        cartographer_engine=cartographer_engine,
        scanner_engine=scanner_engine,
        session_path=base,
    )

    write_token(SCOPE_AGENT, AGENT_TOKEN)
    hook_bus = HookBus()
    set_plugins_enabled()
    loader = PluginLoader(hook_bus)
    loader._session_manager = manager
    await loader.refresh_catalog()

    app.state.session_manager = manager
    app.state.task_store = task_store
    app.state.hook_bus = hook_bus
    app.state.plugin_loader = loader
    app.state.traffic_engine = traffic_engine
    app.state.scanner_engine = scanner_engine
    app.state.cartographer_engine = cartographer_engine
    app.state.llm_client = None

    hunt = HuntService(hunt_engine)
    service = PwnAgentService(hunt_engine)
    run_id = (await hunt.create_run()).item["id"]
    return SpecialistEnv(
        service=service,
        hunt=hunt,
        agents=agents,
        run_id=run_id,
        manager=manager,
        loader=loader,
        task_store=task_store,
        engines=(hunt_engine, agents_engine, traffic_engine, cartographer_engine, scanner_engine, task_engine),
    )


def clear_app_state() -> None:
    """Drop the app state this harness mounted (the app object is global)."""
    for attribute in (
        "session_manager",
        "task_store",
        "hook_bus",
        "plugin_loader",
        "traffic_engine",
        "scanner_engine",
        "cartographer_engine",
        "llm_client",
    ):
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)


# ── direct API calls (second layer: no loop involved) ────────────────────────


@dataclass
class ApiReply:
    status: int
    data: Any


async def api_call(
    method: str,
    path: str,
    *,
    params: dict[str, Any] | None = None,
    json_body: Any = None,
    token: str = AGENT_TOKEN,
) -> ApiReply:
    """One HTTP request straight to the app with an ``agent`` token."""
    import httpx

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport, base_url="http://testserver", timeout=20.0
    ) as client:
        response = await client.request(
            method,
            path,
            params=params,
            json=json_body,
            headers={"Authorization": f"Bearer {token}"},
        )
    try:
        data: Any = response.json()
    except ValueError:
        data = response.text
    return ApiReply(status=response.status_code, data=data)


async def wait_task(task_store: TaskStore, task_id: str, timeout_s: float = 20.0) -> dict:
    """Poll a task row until it reaches a terminal state."""
    deadline = asyncio.get_event_loop().time() + timeout_s
    while asyncio.get_event_loop().time() < deadline:
        task = await task_store.get(task_id)
        if task and task["status"] in ("completed", "failed", "cancelled"):
            return task
        await asyncio.sleep(0.02)
    raise AssertionError(f"task {task_id} did not finish in {timeout_s}s")


__all__ = [
    "AGENT_TOKEN",
    "ALLOWED_TOOLS",
    "ENABLED_PLUGINS",
    "HOST",
    "JS_PATH",
    "OTHER_HOST",
    "OUT_OF_SCOPE_MSG",
    "PING_PATH",
    "PLUGIN_NAME",
    "ROLE",
    "SHADOW_PATH",
    "ApiReply",
    "Lab",
    "LLMToolCall",
    "SessionManagerView",
    "SpecialistEnv",
    "api_call",
    "build_env",
    "clear_app_state",
    "finish",
    "refusal_sentence",
    "resp",
    "seed_for_agent",
    "seed_identity",
    "set_plugins_enabled",
    "tool_message",
    "tool_result",
    "wait_task",
]
