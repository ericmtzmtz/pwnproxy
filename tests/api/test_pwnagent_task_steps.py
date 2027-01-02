"""``GET /api/v1/pwnagent/board/{task_id}/steps``: what a specialist task did.

Real API app over a temporary session database (hunt + pwnagent), with the
rows written through :func:`record_task_steps` (the same function the loop's
checkpoint path calls). Order, paging (``after``/``has_more``), the same
``404``/``409``/``503`` and token rules as ``GET /board/{task_id}``, and a
legacy session database (no steps table) answering an empty list without
creating it.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.ai.llm.models import LLMMessage, LLMToolCall
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.task_steps import record_task_steps
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app

BASE = "/api/v1/pwnagent"
AGENT_TOKEN = "test-agent-token-task-steps-2f8b2e1c66"


# ── helpers ──────────────────────────────────────────────────────────────────


def _assistant(text: str, calls: list[LLMToolCall] | None = None) -> LLMMessage:
    return LLMMessage(role="assistant", content=text, tool_calls=list(calls or []))


def _tool(call_id: str, name: str, content: str) -> LLMMessage:
    return LLMMessage(role="tool", content=content, tool_call_id=call_id, name=name)


def _call(cid: str, name: str, arguments: dict) -> LLMToolCall:
    return LLMToolCall(id=cid, name=name, arguments=arguments)


def _kick(client) -> str:
    response = client.post(f"{BASE}/kick", json={})
    assert response.status_code == 201, response.text
    return str(response.json()["run"]["id"])


def _make_task(client, title: str, run_id: str) -> str:
    response = client.post(
        f"{BASE}/board",
        json={"title": title, "role": "pentest-discovery", "run_id": run_id},
    )
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


def _steps(client, task_id: str, **params):
    return client.get(f"{BASE}/board/{task_id}/steps", params=params)


def _seed_steps(engine, run_id: str, task_id: str, count: int) -> None:
    """Three (or *count*) steps in ONE attempt, oldest first."""

    async def _go() -> None:
        history = [_assistant(f"step {index}") for index in range(1, count + 1)]
        await record_task_steps(
            engine, run_id=run_id, task_id=task_id, attempt=1, history=history
        )

    asyncio.run(_go())


class TestStepsRoute:
    def test_steps_come_in_seq_order_with_the_contract_shape(self, board_app):
        run_id = _kick(board_app.client)
        task_id = _make_task(board_app.client, "ordered", run_id)

        async def _seed() -> None:
            await record_task_steps(
                board_app.engine,
                run_id=run_id,
                task_id=task_id,
                attempt=1,
                history=[
                    _assistant("first", [_call("c1", "get_flow", {"flow_id": 7})]),
                    _tool("c1", "get_flow", '<tool_output tool="get_flow">\nflow body\n</tool_output>'),
                    _assistant("second"),
                ],
            )

        asyncio.run(_seed())
        response = _steps(board_app.client, task_id)
        assert response.status_code == 200, response.text
        body = response.json()
        assert sorted(body) == ["data", "has_more"]
        assert body["has_more"] is False
        rows = body["data"]
        assert [
            (r["attempt"], r["step"], r["seq"], r["text"], [c["tool"] for c in r["calls"]])
            for r in rows
        ] == [
            (1, 1, 1, "first", ["get_flow"]),
            (1, 2, 2, "second", []),
        ]
        assert rows[0]["calls"][0] == {
            "tool": "get_flow",
            "arguments": '{"flow_id":7}',
            "status": "ok",
            "result": "flow body",
            "result_truncated": False,
        }
        # ``at`` is an ISO 8601 UTC instant with its zone (not a bare local time).
        assert all(r["at"].endswith("+00:00") for r in rows)

    def test_after_skips_what_was_already_read_and_has_more_pages(self, board_app):
        run_id = _kick(board_app.client)
        task_id = _make_task(board_app.client, "paged", run_id)
        _seed_steps(board_app.engine, run_id, task_id, 3)

        page_one = _steps(board_app.client, task_id, limit=2)
        assert page_one.status_code == 200, page_one.text
        first = page_one.json()
        assert ([r["seq"] for r in first["data"]], first["has_more"]) == ([1, 2], True)

        page_two = _steps(board_app.client, task_id, after=2, limit=2)
        assert page_two.status_code == 200, page_two.text
        second = page_two.json()
        assert ([r["seq"] for r in second["data"]], second["has_more"]) == ([3], False)

        past_the_end = _steps(board_app.client, task_id, after=3)
        assert (past_the_end.status_code, past_the_end.json()) == (
            200,
            {"data": [], "has_more": False},
        )

    def test_an_old_task_without_steps_is_an_empty_list(self, board_app):
        run_id = _kick(board_app.client)
        task_id = _make_task(board_app.client, "no steps yet", run_id)
        response = _steps(board_app.client, task_id)
        assert (response.status_code, response.json()) == (
            200,
            {"data": [], "has_more": False},
        )

    def test_unknown_task_is_404(self, board_app):
        _kick(board_app.client)
        response = _steps(board_app.client, "no-such-task")
        assert (response.status_code, response.json()) == (
            404,
            {"detail": "Task not found"},
        )

    def test_without_active_session_is_409(self, board_app):
        board_app.sm.has_active_session = False
        response = _steps(board_app.client, "whatever")
        assert response.status_code == 409, response.text

    def test_without_engine_is_503(self, board_app):
        board_app.sm.get_hunt_engine.return_value = None
        response = _steps(board_app.client, "whatever")
        assert response.status_code == 503, response.text

    @pytest.mark.parametrize("value", ["-1", "abc", "1.5"])
    def test_a_negative_or_unreadable_after_is_422(self, board_app, value):
        run_id = _kick(board_app.client)
        task_id = _make_task(board_app.client, "bad after", run_id)
        response = _steps(board_app.client, task_id, after=value)
        assert response.status_code == 422, response.text

    @pytest.mark.parametrize("value", ["0", "201", "abc"])
    def test_a_limit_out_of_1_to_200_is_422(self, board_app, value):
        run_id = _kick(board_app.client)
        task_id = _make_task(board_app.client, "bad limit", run_id)
        response = _steps(board_app.client, task_id, limit=value)
        assert response.status_code == 422, response.text

    def test_limit_1_and_200_are_accepted(self, board_app):
        run_id = _kick(board_app.client)
        task_id = _make_task(board_app.client, "bound limits", run_id)
        _seed_steps(board_app.engine, run_id, task_id, 1)
        one = _steps(board_app.client, task_id, limit=1)
        two_hundred = _steps(board_app.client, task_id, limit=200)
        assert (one.status_code, two_hundred.status_code) == (200, 200)
        assert ([r["seq"] for r in one.json()["data"]], one.json()["has_more"]) == (
            [1],
            False,
        )

    def test_without_token_is_401(self, board_app):
        response = TestClient(app).get(f"{BASE}/board/some-task/steps")
        assert (response.status_code, response.json()) == (
            401,
            {"detail": "Missing or invalid API token"},
        )

    def test_with_agent_token_is_allowed(self, board_app, agent_headers):
        run_id = _kick(board_app.client)
        task_id = _make_task(board_app.client, "agent reads", run_id)
        _seed_steps(board_app.engine, run_id, task_id, 1)
        response = board_app.client.get(
            f"{BASE}/board/{task_id}/steps", headers=agent_headers
        )
        assert response.status_code == 200, response.text
        assert [r["text"] for r in response.json()["data"]] == ["step 1"]

    def test_a_legacy_database_without_the_table_answers_empty_and_keeps_no_table(
        self, board_app
    ):
        run_id = _kick(board_app.client)
        task_id = _make_task(board_app.client, "legacy", run_id)

        async def _drop() -> None:
            async with board_app.engine.begin() as conn:
                await conn.exec_driver_sql("DROP TABLE pwnagent_task_steps")

        asyncio.run(_drop())
        response = _steps(board_app.client, task_id)
        assert (response.status_code, response.json()) == (
            200,
            {"data": [], "has_more": False},
        )

        async def _exists() -> str | None:
            async with board_app.engine.connect() as conn:
                return (
                    await conn.execute(
                        text(
                            "SELECT name FROM sqlite_master "
                            "WHERE type='table' AND name='pwnagent_task_steps'"
                        )
                    )
                ).scalar()

        assert asyncio.run(_exists()) is None


# ── fixtures ─────────────────────────────────────────────────────────────────


@pytest.fixture
def board_app(api_client, tmp_path):
    """The real API app over a fresh session database (hunt + pwnagent)."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")

    async def _prepare() -> None:
        await HuntStorage(engine).create_table()
        await PwnAgentStorage(engine).create_table()

    asyncio.run(_prepare())
    sm = MagicMock()
    sm.has_active_session = True
    sm.active_name = "demo"
    sm.get_hunt_engine.return_value = engine
    sm.scope = ScopeConfig({"enabled": True, "in_scope": ["*"]})
    app.state.session_manager = sm
    app.state.hook_bus = HookBus()
    with api_client(app) as client:
        yield SimpleNamespace(client=client, sm=sm, engine=engine, tmp_path=tmp_path)
    asyncio.run(engine.dispose())
    for attribute in ("session_manager", "hook_bus", "hunt_engine"):
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)


@pytest.fixture
def agent_headers(tmp_path, monkeypatch):
    """Headers of an ``agent`` token written to a temporary config dir."""
    config_dir = tmp_path / "agent-config"
    config_dir.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    return {"Authorization": f"Bearer {AGENT_TOKEN}"}
