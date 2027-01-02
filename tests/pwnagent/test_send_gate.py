"""The per-host request gate carried by the async context to every sender.

The PwnAgent ``requests_per_host`` cap used to count only ``replay_flow`` and
``repeater_send``. The background tools (a scan, a cartographer run, a plugin
action) send from inside the API process, so the tool puts a *gate* on its
context and every send of that context asks it first --
:func:`pwnproxy.shared.send_gate.on_request` is the ``httpx`` request hook of
the clients that reach the target.

Covered here:

* ``scan_target`` follows a redirect across hosts: each hop counts and both
  hosts are charged (a.test sent=1, b.test sent=1, and a.test's cap is what
  refuses the next hop of that host).
* A host whose cap is spent never reaches the transport for that host (the
  list of requests the transport saw is exact), while another host still goes.
* ``RequestReplayer.replay`` on an exhausted host answers ``None`` and counts
  the refusal as a failed request (``HostRequestLimitReached``).
* ``StaticAssetFetcher.get`` counts its own request (the fetcher's own client,
  never an injected one).
* The real ``trigger_scan`` tool against a minimal FastAPI app: the route
  launches the job with ``asyncio.create_task`` and the job still sees its
  run's gate; after the tool answers, its own context has no gate.
* Without a gate installed nothing is counted (manual API use, the CLI).

No real network and no port is opened: every sender talks to an in-memory
``httpx.MockTransport`` that records the requests it saw.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.services.cartographer.asset_fetcher import StaticAssetFetcher
from pwnproxy.services.hunt.storage import HuntRunORM, HuntStorage
from pwnproxy.services.pwnagent.api_client import InProcessAgentApi
from pwnproxy.services.pwnagent.host_budget import HostBudget
from pwnproxy.services.pwnagent.host_requests import usage
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.tool_contract import ToolContext
from pwnproxy.services.pwnagent.tools import build_tool_registry
from pwnproxy.services.scan.runner import scan_target
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.replayer import RequestReplayer
from pwnproxy.shared.send_gate import (
    HostRequestLimitReached,
    current_send_gate,
    on_request,
    use_send_gate,
)
from pwnproxy.shared.task_model import create_task_engine, init_task_db

AGENT_TOKEN = "test-send-gate-agent-token-4f1c"

#: The exact refusal text for a.test whose cap is spent (contract wording).
EXHAUSTED_A_1 = (
    "error: request limit reached for host a.test (1 per run). "
    "Other hosts are still available: do not retry this host; "
    "finish with the evidence you have."
)

#: The same refusal for b.test after its first send.
EXHAUSTED_B_2 = (
    "error: request limit reached for host b.test (2 per run). "
    "Other hosts are still available: do not retry this host; "
    "finish with the evidence you have."
)


async def _no_sleep(_seconds: float) -> None:
    return None


def _engine(tmp_path):
    return create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")


async def _ready(tmp_path, *, limits=None):
    """A real ``hunt.db`` with the tables and the run row the gate counts on."""
    engine = _engine(tmp_path)
    await PwnAgentStorage(engine).create_table()
    await HuntStorage(engine).create_table()
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        session.add(
            HuntRunORM(
                id="run-1",
                status="running",
                started_at="2026-12-31T00:00:00+00:00",
                model_policy="{}",
                run_mode=None if limits is None else "ask_me",
                run_limits=None if limits is None else json.dumps(limits),
            )
        )
        await session.commit()
    return engine


class _Recorder:
    """In-memory transport: records each hop's exact URL and answers per URL."""

    def __init__(self, routes: dict[str, tuple[int, str | None]] | None = None) -> None:
        self.seen: list[str] = []
        self.routes: dict[str, tuple[int, str | None]] = dict(routes or {})

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.seen.append(url)
        status, location = self.routes.get(url, (200, None))
        headers = {"location": location} if location else {}
        return httpx.Response(status, headers=headers, content=b"ok")


#: The client ``scan_target`` builds, routed to the recorder of the test that
#: set the route table (the ``event_hooks`` of the real factory are kept).


@pytest.fixture
def scan_client(monkeypatch):
    """Redirect ``scan_target``'s ``httpx.AsyncClient`` to an in-memory transport.

    Returns the recorder the test reads; call it (``recorder.routes = {...}``)
    before ``scan_target`` runs to answer a URL with a redirect.
    """
    real = httpx.AsyncClient
    recorder = _Recorder()

    def factory(*args, **kwargs):
        return real(*args, transport=httpx.MockTransport(recorder.handler), **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", factory)
    return recorder


class _StubLoader:
    """A loader that runs no scanner (the runner only needs ``run_scan``)."""

    def __init__(self) -> None:
        self.scans: list[str] = []

    async def run_scan(self, flow):
        self.scans.append(flow.url)
        return []

    def collect_coverage(self) -> dict:
        return {}


def _point(host: str, url: str) -> InjectionPoint:
    return InjectionPoint(
        name="q",
        value="1",
        location="query",
        flow_id="f1",
        method="GET",
        url=url,
        host=host,
        path="/x",
        original_headers={"Host": host},
        original_body=None,
    )


class TestScanTargetGate:
    @pytest.mark.asyncio
    async def test_redirect_across_hosts_charges_both_hosts(self, tmp_path, scan_client):
        engine = await _ready(tmp_path, limits={"requests_per_host": 5})
        scan_client.routes = {"https://a.test/start": (302, "https://b.test/final")}

        with use_send_gate(HostBudget(lambda: engine).gate("run-1")):
            await scan_target(_StubLoader(), "https://a.test/start", 5, db_path=None)

        assert scan_client.seen == ["https://a.test/start", "https://b.test/final"]
        assert await usage(engine, "run-1", cap=5) == [
            {"host": "a.test", "sent": 1, "exhausted": False},
            {"host": "b.test", "sent": 1, "exhausted": False},
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_exhausted_host_never_reaches_the_transport(self, tmp_path, scan_client):
        engine = await _ready(tmp_path, limits={"requests_per_host": 1})
        scan_client.routes = {"https://a.test/one": (302, "https://b.test/x")}

        with use_send_gate(HostBudget(lambda: engine).gate("run-1")):
            # One scan: the first hop to a.test goes, and the redirect hop to
            # b.test is still allowed (b.test's own cap is untouched).
            found = await scan_target(_StubLoader(), "https://a.test/one", 5, db_path=None)
            # a.test is now spent: a second request of that host is refused
            # before the transport ever sees it.
            with pytest.raises(HostRequestLimitReached) as refused:
                await scan_target(_StubLoader(), "https://a.test/two", 5, db_path=None)

        assert found == []
        assert scan_client.seen == ["https://a.test/one", "https://b.test/x"]
        assert str(refused.value) == EXHAUSTED_A_1
        assert isinstance(refused.value, httpx.RequestError)
        assert await usage(engine, "run-1", cap=1) == [
            {"host": "a.test", "sent": 1, "exhausted": True},
            {"host": "b.test", "sent": 1, "exhausted": True},
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_refused_redirect_hop_is_never_sent(self, tmp_path, scan_client):
        engine = await _ready(tmp_path, limits={"requests_per_host": 2})
        gate = HostBudget(lambda: engine).gate("run-1")
        scan_client.routes = {"https://a.test/one": (302, "https://b.test/x")}
        # b.test is already at its cap (two sends outside the scan).
        await gate("https://b.test/seen-one")
        await gate("https://b.test/seen-two")

        with use_send_gate(gate):
            with pytest.raises(HostRequestLimitReached):
                await scan_target(_StubLoader(), "https://a.test/one", 5, db_path=None)

        # Only the first hop left; the redirect hop to the spent host did not.
        assert scan_client.seen == ["https://a.test/one"]
        assert await usage(engine, "run-1", cap=2) == [
            {"host": "a.test", "sent": 1, "exhausted": False},
            {"host": "b.test", "sent": 2, "exhausted": True},
        ]
        await engine.dispose()


class TestReplayerGate:
    @pytest.mark.asyncio
    async def test_exhausted_host_answers_none_and_counts_as_failed(self, tmp_path, scan_client):
        engine = await _ready(tmp_path, limits={"requests_per_host": 1})
        # The replayer keeps its own client factory and its gate hook: only the
        # transport is replaced, so the hook under test is the real one.
        replayer = RequestReplayer()
        try:
            with use_send_gate(HostBudget(lambda: engine).gate("run-1")):
                first = await replayer.replay(_point("a.test", "https://a.test/x"), "1", timeout=5.0)
                second = await replayer.replay(_point("a.test", "https://a.test/x"), "2", timeout=5.0)
        finally:
            await replayer._client.aclose()

        assert (first is not None, second) == (True, None)
        assert scan_client.seen == ["https://a.test/x?q=1"]
        assert (replayer.requests_failed, replayer.last_failure_type) == (1, "HostRequestLimitReached")
        assert await usage(engine, "run-1", cap=1) == [
            {"host": "a.test", "sent": 1, "exhausted": True}
        ]
        await engine.dispose()


class TestAssetFetcherGate:
    @pytest.mark.asyncio
    async def test_get_counts_its_request(self, tmp_path, monkeypatch):
        engine = await _ready(tmp_path, limits={"requests_per_host": 5})
        recorder = _Recorder()
        real = httpx.AsyncClient
        monkeypatch.setattr(
            httpx,
            "AsyncClient",
            lambda *a, **kw: real(*a, transport=httpx.MockTransport(recorder.handler), **kw),
        )
        fetcher = StaticAssetFetcher(
            str(tmp_path / "asset_cache"),
            scope=ScopeConfig({"enabled": True, "in_scope": ["https://app.example.com/*"]}),
            sleep=_no_sleep,
        )
        try:
            with use_send_gate(HostBudget(lambda: engine).gate("run-1")):
                result = await fetcher.get("https://app.example.com/app.js")
        finally:
            await fetcher.aclose()

        assert result.status_code == 200
        assert recorder.seen == ["https://app.example.com/app.js"]
        assert await usage(engine, "run-1", cap=5) == [
            {"host": "app.example.com", "sent": 1, "exhausted": False}
        ]
        await engine.dispose()


class TestTriggerScanToolGate:
    @pytest.mark.asyncio
    async def test_the_background_job_sees_its_runs_gate(self, tmp_path, monkeypatch):
        """The route launches the job with create_task; the job still sees the gate."""
        config_dir = tmp_path / "config"
        config_dir.mkdir()
        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
        monkeypatch.delenv("PWNPROXY_MCP_TOKEN", raising=False)
        write_token(SCOPE_AGENT, AGENT_TOKEN)

        engine = await _ready(tmp_path, limits={"requests_per_host": 1})
        task_engine = create_task_engine(str(tmp_path))
        await init_task_db(task_engine)
        store = TaskStore(task_engine)
        await store.init()

        recorder = _Recorder()
        seen_by_job: list[str] = []
        job_done = asyncio.Event()

        async def fake_scan_target(*args, **kwargs):
            # The job's own send: a client carrying the real gate hook, routed
            # to the in-memory transport (no network, no port).
            seen_by_job.append(current_send_gate() is not None)  # type: ignore[arg-type]
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(recorder.handler),
                event_hooks={"request": [on_request]},
            ) as client:
                await client.get(args[1])
            job_done.set()

        monkeypatch.setattr("pwnproxy.services.scan.runner.scan_target", fake_scan_target)

        app = FastAPI()

        @app.post("/api/v1/scan")
        async def _launch():
            task_id = await store.create("scan", {"url": "https://a.test/start"}, session_name="demo")
            # The API's own launch path: a task that copies the context.
            store.track(task_id, fake_scan_target(_StubLoader(), "https://a.test/start", 5))
            return JSONResponse({"scan_id": task_id, "task_id": task_id, "status": "running"})

        @app.get("/api/v1/scan/{scan_id}")
        async def _poll(scan_id: str):
            return {"scan_id": scan_id, "status": "completed", "result": {"findings": []}}

        session_mgr = SimpleNamespace(
            has_active_session=True,
            active_name="demo",
            task_store=store,
            scope=ScopeConfig({"enabled": True, "in_scope": ["a.test/*"]}),
        )
        previous = getattr(app.state, "session_manager", None)
        app.state.session_manager = session_mgr
        app.state.hook_bus = None

        api = InProcessAgentApi(app, token=lambda: AGENT_TOKEN)
        registry = build_tool_registry(
            api, wait_s=0, sleep=_no_sleep, host_budget=HostBudget(lambda: engine)
        )
        definition = registry["trigger_scan"]
        assert definition.handler is not None
        ctx = ToolContext(run_id="run-1", task_id="agent-task-1", role="surface-cleaner")
        try:
            result = await definition.handler(ctx, definition.args_model(url="https://a.test/start"))
            after_tool = current_send_gate()
            await job_done.wait()
        finally:
            await api.aclose()
            if previous is not None:
                app.state.session_manager = previous
            await task_engine.dispose()

        assert result.ok is True
        assert seen_by_job == [True]
        assert recorder.seen == ["https://a.test/start"]
        assert after_tool is None
        assert await usage(engine, "run-1", cap=1) == [
            {"host": "a.test", "sent": 1, "exhausted": True}
        ]
        await engine.dispose()


class TestNoGate:
    @pytest.mark.asyncio
    async def test_without_a_gate_nothing_is_counted(self, tmp_path):
        engine = await _ready(tmp_path, limits={"requests_per_host": 1})
        recorder = _Recorder()
        client = httpx.AsyncClient(
            transport=httpx.MockTransport(recorder.handler),
            event_hooks={"request": [on_request]},
        )
        try:
            first = await client.get("https://a.test/one")
            second = await client.get("https://a.test/two")
        finally:
            await client.aclose()
        assert (first.status_code, second.status_code) == (200, 200)
        assert recorder.seen == ["https://a.test/one", "https://a.test/two"]
        assert await usage(engine, "run-1", cap=1) == []
        await engine.dispose()
