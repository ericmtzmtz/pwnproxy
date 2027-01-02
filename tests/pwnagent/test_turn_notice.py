"""The turn notices the worker posts in the chat (failed turn / person not answered).

Real temporary SQLite and real services; ``run_turn`` is substituted (the
same way ``test_worker.py`` does it) and the orchestrator never runs. The
worker is driven through a real ``TaskStore`` and its poll loop.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent import worker as worker_module
from pwnproxy.services.pwnagent.config import PwnAgentConfig
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.turn import TurnRunResult
from pwnproxy.services.pwnagent.worker import PwnAgentWorker
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.store import TaskStore

TURN_FAILED_BODY = "The orchestrator could not finish its turn: model down."
PERSON_NOT_ANSWERED_BODY = "The orchestrator ended its turn without answering your message."


class FakeSessionManager:
    def __init__(self, engine: AsyncEngine, name: str | None = "session-a") -> None:
        self._engine = engine
        self._name = name

    @property
    def active_name(self) -> str | None:
        return self._name

    def get_hunt_engine(self) -> AsyncEngine:
        return self._engine


@dataclass
class _Env:
    service: PwnAgentService
    hunt: HuntService
    engine: AsyncEngine
    agents: AgentsStorage
    session_manager: FakeSessionManager
    task_store: TaskStore
    run_id: str
    engines: tuple[AsyncEngine, ...] = ()

    async def dispose(self) -> None:
        await self.task_store.cancel_all()
        for engine in self.engines:
            await engine.dispose()


async def _make_env(tmp_path, *, subdir: str = "env") -> _Env:
    base = tmp_path / subdir
    base.mkdir(parents=True, exist_ok=True)
    engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'hunt.db').as_posix()}")
    await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    await TaskStore(engine).init()
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'agents.db').as_posix()}")
    agents = AgentsStorage(agents_engine)
    await agents.create_table()
    hunt = HuntService(engine)
    service = PwnAgentService(engine)
    run_id = (await hunt.create_run()).item["id"]
    return _Env(
        service=service,
        hunt=hunt,
        engine=engine,
        agents=agents,
        session_manager=FakeSessionManager(engine),
        task_store=TaskStore(engine),
        run_id=run_id,
        engines=(engine, agents_engine),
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


def _make_worker(env: _Env) -> PwnAgentWorker:
    scope = ScopeConfig({"enabled": True, "in_scope": ["example.com"], "out_of_scope": []})
    return PwnAgentWorker(
        service=env.service,
        hunt=env.hunt,
        agents=env.agents,
        get_scope=lambda: scope,
        llm=FakeLLMClient([]),
        config=PwnAgentConfig(max_cost_per_run_usd=1000.0, max_turns_without_human=1000),
        task_store=env.task_store,
        session_manager=env.session_manager,
        poll_interval_s=0.02,
    )


@dataclass
class _TurnDouble:
    """The ``run_turn`` substitute: records the turn ids and returns a result."""

    failed: bool = False
    error: str | None = None
    on_run: object = None
    seen_turn_ids: list[int | None] = field(default_factory=list)

    async def __call__(self, deps, llm, **kwargs) -> TurnRunResult:
        self.seen_turn_ids.append(kwargs.get("turn_id"))
        if callable(self.on_run):
            await self.on_run()
        return TurnRunResult(
            failed=self.failed,
            error=self.error,
            cost_usd=0.0,
            cost_unknown_calls=0,
            model="fake-1",
            any_task_ended=False,
        )


def _install_run_turn(monkeypatch, double: _TurnDouble) -> _TurnDouble:
    monkeypatch.setattr(worker_module, "run_turn", double)
    return double


async def _enqueue(env: _Env, trigger: str, trigger_ref: str | None = None) -> int:
    return (await env.service.enqueue_turn(env.run_id, trigger=trigger, trigger_ref=trigger_ref)).item["id"]


async def _messages(env: _Env) -> list[dict]:
    return (await env.service.list_messages(run_id=env.run_id, limit=1000)).item["messages"]


async def _wait_until(predicate, *, timeout: float = 15.0) -> None:
    async def _check() -> None:
        while not await predicate():
            await asyncio.sleep(0.02)

    await asyncio.wait_for(_check(), timeout=timeout)


async def _turn_state(env: _Env, turn_id: int) -> str:
    return str((await env.service.get_turn(turn_id)).item["state"])


async def _wait_turn_finished(env: _Env, turn_id: int) -> None:
    await _wait_until(lambda: _turn_finished(env, turn_id))


async def _turn_finished(env: _Env, turn_id: int) -> bool:
    return (await _turn_state(env, turn_id)) in ("done", "failed", "cancelled")


def _turn_notices(messages: list[dict]) -> list[dict]:
    return [
        message
        for message in messages
        if message["author_kind"] == "system"
        and message["author"] == "pwnagent-worker"
        and message["kind"] == "system"
        and isinstance(message["payload"], dict)
        and "notice" in message["payload"]
    ]


def _notice_fields(message: dict) -> dict:
    return {key: message[key] for key in ("author_kind", "author", "kind", "body", "payload", "task_id")}


class TestTurnFailedNotice:
    @pytest.mark.asyncio
    async def test_failed_turn_posts_one_system_notice(self, make_env, monkeypatch):
        env = await make_env()
        _install_run_turn(monkeypatch, _TurnDouble(failed=True, error="model down"))
        worker = _make_worker(env)
        turn_id = await _enqueue(env, "kickoff")

        await worker.start()
        try:
            await _wait_turn_finished(env, turn_id)
            await _wait_until(lambda: _notices_present(env))
        finally:
            await worker.stop()

        notices = _turn_notices(await _messages(env))
        assert [_notice_fields(message) for message in notices] == [
            {
                "author_kind": "system",
                "author": "pwnagent-worker",
                "kind": "system",
                "body": TURN_FAILED_BODY,
                "payload": {"notice": "turn_failed", "turn_id": turn_id},
                "task_id": None,
            }
        ]

    @pytest.mark.asyncio
    async def test_two_failed_turns_with_the_same_error_post_one_notice(self, make_env, monkeypatch):
        env = await make_env()
        _install_run_turn(monkeypatch, _TurnDouble(failed=True, error="model down"))
        worker = _make_worker(env)
        first = await _enqueue(env, "manual")

        await worker.start()
        try:
            await _wait_turn_finished(env, first)
            await _wait_until(lambda: _notices_present(env))
            second = await _enqueue(env, "manual")
            await _wait_turn_finished(env, second)
            await asyncio.sleep(0.3)
        finally:
            await worker.stop()

        assert [turn["state"] for turn in await _turns(env)] == ["failed", "failed"]
        notices = _turn_notices(await _messages(env))
        assert [message["payload"]["notice"] for message in notices] == ["turn_failed"]
        assert notices[0]["payload"]["turn_id"] == first

    @pytest.mark.asyncio
    async def test_a_person_message_between_failures_allows_a_second_notice(
        self, make_env, monkeypatch
    ):
        env = await make_env()
        _install_run_turn(monkeypatch, _TurnDouble(failed=True, error="model down"))
        worker = _make_worker(env)
        first = await _enqueue(env, "manual")

        await worker.start()
        try:
            await _wait_turn_finished(env, first)
            await _wait_until(lambda: _notices_present(env))
            await env.service.post_message(
                env.run_id,
                author_kind="human",
                author="eric",
                kind="text",
                body="still there?",
            )
            second = await _enqueue(env, "manual")
            await _wait_turn_finished(env, second)
            await _wait_until(lambda: _notices_for_turn(env, second))
        finally:
            await worker.stop()

        notices = _turn_notices(await _messages(env))
        assert [message["payload"] for message in notices] == [
            {"notice": "turn_failed", "turn_id": first},
            {"notice": "turn_failed", "turn_id": second},
        ]


class TestPersonNotAnsweredNotice:
    @pytest.mark.asyncio
    async def test_unanswered_person_message_gets_one_notice_and_is_not_repeated(
        self, make_env, monkeypatch
    ):
        env = await make_env()
        _install_run_turn(monkeypatch, _TurnDouble())
        worker = _make_worker(env)
        person = (
            await env.service.post_message(
                env.run_id,
                author_kind="human",
                author="eric",
                kind="text",
                body="what did you find?",
            )
        ).item
        first = await _enqueue(env, "manual")

        await worker.start()
        try:
            await _wait_turn_finished(env, first)
            await _wait_until(lambda: _notices_present(env))
            second = await _enqueue(env, "manual")
            await _wait_turn_finished(env, second)
            await asyncio.sleep(0.3)
        finally:
            await worker.stop()

        notices = _turn_notices(await _messages(env))
        assert [_notice_fields(message) for message in notices] == [
            {
                "author_kind": "system",
                "author": "pwnagent-worker",
                "kind": "system",
                "body": PERSON_NOT_ANSWERED_BODY,
                "payload": {
                    "notice": "person_not_answered",
                    "turn_id": first,
                    "message_id": person["id"],
                },
                "task_id": None,
            }
        ]

    @pytest.mark.asyncio
    async def test_person_message_posted_during_the_turn_gets_no_notice(
        self, make_env, monkeypatch
    ):
        env = await make_env()

        async def post_during() -> None:
            await env.service.post_message(
                env.run_id,
                author_kind="human",
                author="eric",
                kind="text",
                body="while you were out",
            )

        double = _install_run_turn(monkeypatch, _TurnDouble(on_run=post_during))
        worker = _make_worker(env)
        turn_id = await _enqueue(env, "manual")

        await worker.start()
        try:
            await _wait_turn_finished(env, turn_id)
            await asyncio.sleep(0.3)
        finally:
            await worker.stop()

        assert double.seen_turn_ids == [turn_id]
        assert _turn_notices(await _messages(env)) == []

    @pytest.mark.asyncio
    async def test_answered_person_message_gets_no_notice(self, make_env, monkeypatch):
        env = await make_env()
        _install_run_turn(monkeypatch, _TurnDouble())
        worker = _make_worker(env)
        person = (
            await env.service.post_message(
                env.run_id,
                author_kind="human",
                author="eric",
                kind="text",
                body="what did you find?",
            )
        ).item
        await env.service.post_message(
            env.run_id,
            author_kind="agent",
            author="orchestrator",
            kind="text",
            body="nothing yet",
            in_reply_to=person["id"],
        )
        turn_id = await _enqueue(env, "manual")

        await worker.start()
        try:
            await _wait_turn_finished(env, turn_id)
            await asyncio.sleep(0.3)
        finally:
            await worker.stop()

        assert _turn_notices(await _messages(env)) == []


async def _notices_present(env: _Env) -> bool:
    return bool(_turn_notices(await _messages(env)))


async def _notices_for_turn(env: _Env, turn_id: int) -> bool:
    return any(
        message["payload"].get("turn_id") == turn_id
        for message in _turn_notices(await _messages(env))
    )


async def _turns(env: _Env) -> list[dict]:
    return (await env.service.list_turns(env.run_id)).item["turns"]
