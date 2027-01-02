"""The per-run, per-host request limit enforced on the request tools.

The counter is a real SQLite ``hunt.db`` (created by ``PwnAgentStorage`` and
``HuntStorage``); the tools call a fake ``AgentApi`` that counts every call it
receives, so "the API was never called" is a fact of the test and not an
assumption.

Covered: the cap refusing the third request to one host while another host
stays open, ``replay_flow`` without ``url`` counting on the stored flow's
host, the 4xx/5xx settle split, a cancellation counting as sent and leaving
nothing reserved, two concurrent calls sharing one request, and a run with no
stored limits never being refused while still being counted.

Every database is a ``tmp_path`` file; nothing touches ``~/.pwnproxy``.
"""

from __future__ import annotations

import asyncio
import json

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.services.hunt.storage import HuntRunORM, HuntStorage
from pwnproxy.services.pwnagent.api_client import ApiReply
from pwnproxy.services.pwnagent.host_budget import HostBudget
from pwnproxy.services.pwnagent.host_requests import usage
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.tool_contract import ToolContext
from pwnproxy.services.pwnagent.tools import build_tool_registry

CTX = ToolContext(run_id="run-1", task_id="agent-task-1", role="surface-cleaner")

#: The exact refusal text for a host whose cap is spent (contract wording).
EXHAUSTED_A = (
    "error: request limit reached for host a.test (2 per run). "
    "Other hosts are still available: do not retry this host; "
    "finish with the evidence you have."
)


async def _no_sleep(_seconds: float) -> None:
    return None


class CountingApi:
    """In-memory AgentApi: counts every call and answers with a set status.

    ``status`` is the status every reply carries unless the call is a flow
    read, which always answers ``200`` with the stored flow's URL.
    """

    def __init__(
        self,
        *,
        status: int = 200,
        flow_url: str = "https://a.test/x",
        missing_flows: tuple[int, ...] = (),
    ) -> None:
        self.status = status
        self.flow_url = flow_url
        self.missing_flows = set(missing_flows)
        self.calls: list[tuple[str, str]] = []
        #: Set by a test to make the next call block until released.
        self.block: asyncio.Event | None = None
        #: Set by a test to count how many calls reached ``call``.
        self.started = asyncio.Event()

    async def call(self, method, path, *, params=None, json=None) -> ApiReply:
        self.calls.append((method, path))
        if method == "GET" and path.startswith("/api/v1/flows/"):
            flow_id = int(path.rsplit("/", 1)[-1])
            if flow_id in self.missing_flows:
                return ApiReply(status=404, data={"detail": "Flow not found"})
            return ApiReply(status=200, data={"id": flow_id, "method": "GET", "url": self.flow_url})
        if self.block is not None:
            self.started.set()
            await self.block.wait()
        if 200 <= self.status < 300:
            return ApiReply(
                status=self.status,
                data={"task_id": "t-1", "status_code": 200, "url_sent": "https://a.test/x"},
            )
        return ApiReply(status=self.status, data={"detail": "refused"})


def _engine(tmp_path):
    return create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")


async def _ready(tmp_path, *, limits=None, run_id="run-1", create_run=True):
    """A real ``hunt.db`` with the pwnagent and hunt tables and one run row.

    ``limits=None`` with ``create_run=True`` is a run that exists with no
    stored limits (a ``supervised``/pre-column run); ``create_run=False`` is
    a run the engine does not know at all.
    """
    engine = _engine(tmp_path)
    await PwnAgentStorage(engine).create_table()
    await HuntStorage(engine).create_table()
    if create_run:
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            session.add(
                HuntRunORM(
                    id=run_id,
                    status="running",
                    started_at="2026-12-31T00:00:00+00:00",
                    model_policy="{}",
                    run_mode=None if limits is None else "ask_me",
                    run_limits=None if limits is None else json.dumps(limits),
                )
            )
            await session.commit()
    return engine


def _registry(api: CountingApi, engine):
    return build_tool_registry(
        api,
        wait_s=0,
        sleep=_no_sleep,
        host_budget=HostBudget(lambda: engine),
    )


async def _replay(registry, **kwargs):
    definition = registry["replay_flow"]
    assert definition.handler is not None
    return await definition.handler(CTX, definition.args_model(**kwargs))


async def _send(registry, raw_request):
    definition = registry["repeater_send"]
    assert definition.handler is not None
    return await definition.handler(CTX, definition.args_model(raw_request=raw_request))


raw_a = "GET /x HTTP/1.1\r\nHost: a.test\r\n\r\n"
raw_b = "GET /x HTTP/1.1\r\nHost: b.test\r\n\r\n"


class TestExhaustion:
    @pytest.mark.asyncio
    async def test_third_replay_to_a_is_refused_and_b_still_goes(self, tmp_path):
        engine = await _ready(tmp_path, limits={"requests_per_host": 2})
        api = CountingApi()
        registry = _registry(api, engine)

        first = await _replay(registry, flow_id=1, url="https://a.test/one")
        second = await _replay(registry, flow_id=1, url="https://a.test/two")
        assert (first.ok, second.ok) == (True, True)

        before = len([call for call in api.calls if call[0] == "POST"])
        third = await _replay(registry, flow_id=1, url="https://a.test/three")
        assert third.ok is False
        assert json.loads(third.content) == {"error": EXHAUSTED_A}
        # The API was never called for the refused request.
        assert len([call for call in api.calls if call[0] == "POST"]) == before == 2

        # Another host is still open in the same run.
        other = await _replay(registry, flow_id=1, url="https://b.test/x")
        assert other.ok is True
        assert await usage(engine, "run-1", cap=2) == [
            {"host": "a.test", "sent": 2, "exhausted": True},
            {"host": "b.test", "sent": 1, "exhausted": False},
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_the_cap_also_blocks_repeater_send(self, tmp_path):
        engine = await _ready(tmp_path, limits={"requests_per_host": 1})
        api = CountingApi()
        registry = _registry(api, engine)

        assert (await _send(registry, raw_a)).ok is True
        refused = await _send(registry, raw_a)
        assert refused.ok is False
        assert json.loads(refused.content) == {
            "error": (
                "error: request limit reached for host a.test (1 per run). "
                "Other hosts are still available: do not retry this host; "
                "finish with the evidence you have."
            )
        }
        assert (await _send(registry, raw_b)).ok is True
        await engine.dispose()


class TestReplayWithoutUrl:
    @pytest.mark.asyncio
    async def test_replay_without_url_counts_on_the_stored_flows_host(self, tmp_path):
        engine = await _ready(tmp_path, limits={"requests_per_host": 1})
        api = CountingApi(flow_url="https://a.test/stored")
        registry = _registry(api, engine)

        assert (await _replay(registry, flow_id=1)).ok is True
        refused = await _replay(registry, flow_id=1)
        assert refused.ok is False
        assert EXHAUSTED_A.replace("2 per run", "1 per run") in refused.content
        assert await usage(engine, "run-1", cap=1) == [
            {"host": "a.test", "sent": 1, "exhausted": True}
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_unreadable_flow_is_refused_without_sending(self, tmp_path):
        engine = await _ready(tmp_path, limits={"requests_per_host": 5})
        api = CountingApi(missing_flows=(9,))
        registry = _registry(api, engine)

        refused = await _replay(registry, flow_id=9)
        assert refused.ok is False
        assert json.loads(refused.content) == {
            "error": (
                "flow 9 could not be read; the host of the replay cannot be "
                "determined, so it was not sent"
            )
        }
        assert [call for call in api.calls if call[0] == "POST"] == []
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_unparseable_raw_request_is_refused_without_sending(self, tmp_path):
        engine = await _ready(tmp_path, limits={"requests_per_host": 5})
        api = CountingApi()
        registry = _registry(api, engine)

        refused = await _send(registry, "GARBAGE")
        assert refused.ok is False
        assert json.loads(refused.content) == {
            "error": (
                "raw_request could not be parsed into a URL; the host of the "
                "request cannot be determined, so it was not sent"
            )
        }
        assert [call for call in api.calls if call[0] == "POST"] == []
        await engine.dispose()


class TestSettle:
    @pytest.mark.asyncio
    async def test_4xx_counts_zero_and_5xx_counts_one(self, tmp_path):
        engine = await _ready(tmp_path, limits={"requests_per_host": 10})
        api = CountingApi(status=403)
        registry = _registry(api, engine)

        assert (await _replay(registry, flow_id=1, url="https://a.test/refused")).ok is False
        assert await usage(engine, "run-1", cap=10) == [
            {"host": "a.test", "sent": 0, "exhausted": False}
        ]

        api.status = 502
        assert (await _replay(registry, flow_id=1, url="https://a.test/broken")).ok is False
        assert await usage(engine, "run-1", cap=10) == [
            {"host": "a.test", "sent": 1, "exhausted": False}
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_cancellation_counts_as_sent_and_reserves_nothing(self, tmp_path):
        engine = await _ready(tmp_path, limits={"requests_per_host": 10})
        api = CountingApi()
        api.block = asyncio.Event()
        registry = _registry(api, engine)

        task = asyncio.create_task(_replay(registry, flow_id=1, url="https://a.test/slow"))
        await asyncio.wait_for(api.started.wait(), timeout=5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert await usage(engine, "run-1", cap=10) == [
            {"host": "a.test", "sent": 1, "exhausted": False}
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_two_concurrent_calls_with_cap_one_let_exactly_one_through(self, tmp_path):
        engine = await _ready(tmp_path, limits={"requests_per_host": 1})
        api = CountingApi()
        api.block = asyncio.Event()
        registry = _registry(api, engine)

        first = asyncio.create_task(_replay(registry, flow_id=1, url="https://a.test/first"))
        await asyncio.wait_for(api.started.wait(), timeout=5)
        second = await _replay(registry, flow_id=1, url="https://a.test/second")
        assert second.ok is False
        assert EXHAUSTED_A.replace("2 per run", "1 per run") in second.content

        api.block.set()
        assert (await first).ok is True
        assert len([call for call in api.calls if call[0] == "POST"]) == 1
        assert await usage(engine, "run-1", cap=1) == [
            {"host": "a.test", "sent": 1, "exhausted": True}
        ]
        await engine.dispose()


class TestNoLimits:
    @pytest.mark.asyncio
    async def test_a_run_without_limits_never_blocks_and_still_counts(self, tmp_path):
        engine = await _ready(tmp_path, limits=None)
        api = CountingApi()
        registry = _registry(api, engine)

        for _ in range(3):
            assert (await _replay(registry, flow_id=1, url="https://a.test/x")).ok is True
        assert await usage(engine, "run-1", cap=None) == [
            {"host": "a.test", "sent": 3, "exhausted": False}
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_run_missing_from_the_engine_is_uncounted(self, tmp_path):
        # No run row at all: the call goes out and no counter is created.
        engine = await _ready(tmp_path, create_run=False)
        api = CountingApi()
        registry = _registry(api, engine)

        assert (await _replay(registry, flow_id=1, url="https://a.test/x")).ok is True
        assert await usage(engine, "run-1", cap=1000) == []
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_no_active_session_engine_keeps_the_tools_ungated(self, tmp_path):
        api = CountingApi()
        registry = build_tool_registry(
            api, wait_s=0, sleep=_no_sleep, host_budget=HostBudget(lambda: None)
        )
        assert (await _replay(registry, flow_id=1, url="https://a.test/x")).ok is True

    @pytest.mark.asyncio
    async def test_without_host_budget_nothing_is_counted(self, tmp_path):
        api = CountingApi()
        registry = build_tool_registry(api, wait_s=0, sleep=_no_sleep)
        assert (await _replay(registry, flow_id=1, url="https://a.test/x")).ok is True
        assert (await _send(registry, raw_a)).ok is True
        assert [call[0] for call in api.calls] == ["POST", "POST"]
