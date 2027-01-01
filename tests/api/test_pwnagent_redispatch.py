"""REST contract of ``POST /api/v1/pwnagent/board/{task_id}/redispatch``.

A person relaunches a ``blocked`` board task: the transition back to
``proposed`` (``contracts.py`` legal table) keeping the task's saved progress
(``agent_state``). When the run is active the same ``manual`` turn a chat
message queues today is enqueued; when the run is paused the task is left
``proposed`` and no turn is queued (resume continues it).

Every serialized board task carries ``can_redispatch`` and
``redispatch_blocked_reason``; one function decides both values, and the
route refuses with the same ``{code, text}`` pair.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from sqlalchemy import event
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app

BASE = "/api/v1/pwnagent"
AGENT_TOKEN = "test-agent-token-pwnagent-redispatch-7b2e"

_PROGRESS = {"v": 1, "history": [], "steps": 3}


def _kick(client, **body):
    response = client.post(f"{BASE}/kick", json=body)
    assert response.status_code == 201, response.text
    return response.json()


def _create_task(client, title: str, run_id: str) -> dict:
    response = client.post(
        f"{BASE}/board",
        json={"title": title, "role": "pentest-discovery", "run_id": run_id},
    )
    assert response.status_code == 201, response.text
    return response.json()


def _blocked_task(client, run_id: str, title: str = "stuck task") -> str:
    """Create one task and move it to ``blocked`` (``proposed -> in_progress -> blocked``)."""
    created = _create_task(client, title, run_id)
    for status in ("in_progress", "blocked"):
        moved = client.patch(f"{BASE}/board/{created['id']}", json={"status": status})
        assert moved.status_code == 200, moved.text
    return str(created["id"])


async def _set_agent_state(engine, task_id: str) -> None:
    """Store a checkpoint on the task row (the specialist loop's own write)."""
    await PwnAgentService(engine).patch_task(task_id, agent_state=_PROGRESS)


def _redispatch(client, task_id: str, **kwargs):
    return client.post(f"{BASE}/board/{task_id}/redispatch", **kwargs)


def _turn_states(client, run_id: str) -> list[str]:
    turns = client.get(f"{BASE}/turns", params={"run_id": run_id}).json()["data"]
    return [turn["state"] for turn in turns]


@pytest.fixture
def redispatch_app(api_client, tmp_path):
    """Real API app over a fresh ``hunt.db`` of session ``demo``."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    agents_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
    )

    async def _init() -> None:
        await HuntStorage(engine).create_table()
        await PwnAgentStorage(engine).create_table()

    asyncio.run(_init())
    agents = AgentsStorage(agents_engine)
    sm = MagicMock()
    sm.has_active_session = True
    sm.active_name = "demo"
    sm.get_hunt_engine.return_value = engine
    sm.scope = ScopeConfig({"enabled": True, "in_scope": ["*"]})
    app.state.session_manager = sm
    app.state.agents_storage = agents
    app.state.hook_bus = HookBus()
    with api_client(app) as client:
        yield SimpleNamespace(
            client=client, sm=sm, engine=engine, agents=agents, tmp_path=tmp_path
        )
    asyncio.run(engine.dispose())
    asyncio.run(agents_engine.dispose())
    for attribute in ("session_manager", "agents_storage", "hook_bus", "hunt_engine"):
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)


@pytest.fixture
def agent_headers(tmp_path, monkeypatch):
    config_dir = tmp_path / "agent-config"
    config_dir.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    return {"Authorization": f"Bearer {AGENT_TOKEN}"}


class TestRedispatchHappyPath:
    def test_blocked_task_in_active_run_is_proposed_keeps_progress_and_queues_one_turn(
        self, redispatch_app
    ):
        client = redispatch_app.client
        run_id = _kick(client)["run"]["id"]
        task_id = _blocked_task(client, run_id)
        asyncio.run(_set_agent_state(redispatch_app.engine, task_id))
        # The kickoff turn is queued; claim it so the redispatch's own turn is
        # the only one queued (a new row).
        asyncio.run(PwnAgentService(redispatch_app.engine).claim_turn())
        turns_before = client.get(f"{BASE}/turns", params={"run_id": run_id}).json()["data"]
        assert [t["state"] for t in turns_before] == ["running"]
        response = _redispatch(client, task_id)
        body = response.json()
        detail = client.get(f"{BASE}/board/{task_id}").json()["data"]
        assert (response.status_code, body["task"], sorted(body)) == (
            200,
            detail,
            ["task"],
        )
        assert (
            detail["id"],
            detail["run_id"],
            detail["status"],
            detail["agent_state"],
            detail["can_redispatch"],
            detail["redispatch_blocked_reason"],
        ) == (task_id, run_id, "proposed", _PROGRESS, False, "Task is not blocked")
        listed = [
            row for row in client.get(f"{BASE}/board", params={"run_id": run_id}).json()["data"]
            if row["id"] == task_id
        ]
        assert listed == [detail]
        turns_after = client.get(f"{BASE}/turns", params={"run_id": run_id}).json()["data"]
        new_turns = turns_after[len(turns_before):]
        assert [(t["trigger"], t["state"], t["trigger_ref"]) for t in new_turns] == [
            ("manual", "queued", task_id)
        ]

    def test_paused_run_leaves_task_proposed_without_queueing_a_turn(self, redispatch_app):
        client = redispatch_app.client
        run_id = _kick(client)["run"]["id"]
        task_id = _blocked_task(client, run_id)
        asyncio.run(_set_agent_state(redispatch_app.engine, task_id))
        asyncio.run(PwnAgentService(redispatch_app.engine).claim_turn())
        paused = client.post(f"{BASE}/runs/{run_id}/pause")
        assert paused.status_code == 200, paused.text
        turns_before = client.get(f"{BASE}/turns", params={"run_id": run_id}).json()["data"]
        response = _redispatch(client, task_id)
        assert (response.status_code, response.json()["task"]["status"]) == (200, "proposed")
        turns_after = client.get(f"{BASE}/turns", params={"run_id": run_id}).json()["data"]
        assert turns_after == turns_before


class TestRedispatchRefusals:
    def test_task_not_blocked_is_409_not_blocked(self, redispatch_app):
        client = redispatch_app.client
        run_id = _kick(client)["run"]["id"]
        task = _create_task(client, "already proposed", run_id)
        response = _redispatch(client, task["id"])
        assert (response.status_code, response.json()) == (
            409,
            {"detail": {"code": "not_blocked", "text": "Task is not blocked"}},
        )

    def test_closed_run_is_409_run_closed(self, redispatch_app):
        client = redispatch_app.client
        run_id = _kick(client)["run"]["id"]
        task_id = _blocked_task(client, run_id)
        asyncio.run(HuntService(redispatch_app.engine).close_run(run_id, status="completed"))
        response = _redispatch(client, task_id)
        assert (response.status_code, response.json()) == (
            409,
            {"detail": {"code": "run_closed", "text": "The run is closed"}},
        )

    def test_unknown_task_is_404(self, redispatch_app):
        _kick(redispatch_app.client)
        response = _redispatch(redispatch_app.client, "no-such-task")
        assert (response.status_code, response.json()) == (
            404,
            {"detail": "Task not found"},
        )

    def test_without_active_session_is_409(self, redispatch_app):
        redispatch_app.sm.has_active_session = False
        response = _redispatch(redispatch_app.client, "whatever")
        assert response.status_code == 409, response.text

    def test_agent_token_is_403(self, redispatch_app, agent_headers):
        client = redispatch_app.client
        run_id = _kick(client)["run"]["id"]
        task_id = _blocked_task(client, run_id)
        response = _redispatch(client, task_id, headers=agent_headers)
        assert response.status_code == 403, response.text

    def test_concurrent_double_call_has_one_winner_and_one_not_blocked(self, redispatch_app):
        import os

        import httpx

        client = redispatch_app.client
        run_id = _kick(client)["run"]["id"]
        task_id = _blocked_task(client, run_id)
        asyncio.run(PwnAgentService(redispatch_app.engine).claim_turn())
        headers = {"Authorization": f"Bearer {os.environ['PWNPROXY_API_TOKEN']}"}

        async def _two() -> list[tuple[int, str]]:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as http:
                pair = await asyncio.gather(
                    http.post(f"{BASE}/board/{task_id}/redispatch", headers=headers),
                    http.post(f"{BASE}/board/{task_id}/redispatch", headers=headers),
                )
            return sorted(
                (
                    response.status_code,
                    response.json().get("detail", {}).get("code", "")
                    if response.status_code != 200
                    else "ok",
                )
                for response in pair
            )

        assert asyncio.run(_two()) == [(200, "ok"), (409, "not_blocked")]


class TestBoardCarriesRedispatchFields:
    def test_list_and_detail_carry_can_redispatch_and_reason(self, redispatch_app):
        client = redispatch_app.client
        run_id = _kick(client)["run"]["id"]
        blocked_id = _blocked_task(client, run_id, "blocked one")
        proposed = _create_task(client, "proposed one", run_id)
        listed = client.get(f"{BASE}/board", params={"run_id": run_id}).json()["data"]
        by_id = {row["id"]: row for row in listed}
        detail = client.get(f"{BASE}/board/{blocked_id}").json()["data"]
        assert (
            by_id[blocked_id]["can_redispatch"],
            by_id[blocked_id]["redispatch_blocked_reason"],
            by_id[proposed["id"]]["can_redispatch"],
            by_id[proposed["id"]]["redispatch_blocked_reason"],
            detail == by_id[blocked_id],
        ) == (
            True,
            None,
            False,
            "Task is not blocked",
            True,
        )

    def test_field_values_match_the_route_answer(self, redispatch_app):
        """Board text for a refusal is the same text the route's 409 carries."""
        client = redispatch_app.client
        run_id = _kick(client)["run"]["id"]
        blocked_id = _blocked_task(client, run_id)
        proposed = _create_task(client, "proposed one", run_id)
        shown_blocked = client.get(f"{BASE}/board/{blocked_id}").json()["data"]
        shown_proposed = client.get(f"{BASE}/board/{proposed['id']}").json()["data"]
        refused = _redispatch(client, proposed["id"])
        assert (
            shown_blocked["can_redispatch"],
            shown_blocked["redispatch_blocked_reason"],
            shown_proposed["can_redispatch"],
            shown_proposed["redispatch_blocked_reason"],
            refused.status_code,
            refused.json(),
        ) == (
            True,
            None,
            False,
            "Task is not blocked",
            409,
            {"detail": {"code": "not_blocked", "text": "Task is not blocked"}},
        )
        # Closed run: the board's reason is the route's run_closed text.
        first_closed = client.post(
            f"/api/v1/hunt/runs/{run_id}/close", json={"status": "completed"}
        )
        assert first_closed.status_code == 200, first_closed.text
        other_run = _kick(client)["run"]["id"]
        stuck_id = _blocked_task(client, other_run, "stuck in a closing run")
        closed = client.post(
            f"/api/v1/hunt/runs/{other_run}/close", json={"status": "completed"}
        )
        assert closed.status_code == 200, closed.text
        after = client.get(f"{BASE}/board/{stuck_id}").json()["data"]
        refused = _redispatch(client, stuck_id)
        assert (
            after["can_redispatch"],
            after["redispatch_blocked_reason"],
            refused.status_code,
            refused.json()["detail"]["text"],
        ) == (False, "The run is closed", 409, after["redispatch_blocked_reason"])
        assert refused.json()["detail"]["code"] == "run_closed"


def _is_run_status_query(statement: str) -> bool:
    """The redispatch ``hunt_runs`` read: selects ``id`` and ``status`` only.

    The board route itself resolves the run (a full-row read of ``hunt_runs``)
    before it lists tasks; that query is not the one under test.
    """
    return (
        "SELECT hunt_runs.id, hunt_runs.status" in statement
        and "FROM hunt_runs" in statement
    )


class TestRunStatusQueryBudget:
    """``hunt_runs`` is only read for ``blocked`` tasks -- and once per list.

    ``refusal_code`` checks the task first, so the run's status matters only
    for a ``blocked`` task: a list without one must not read it at all (a
    legacy session database without that table still lists its board).
    """

    def _run_status_queries_for_list(self, redispatch_app, run_id: str) -> list[str]:
        statements: list[str] = []

        def _record(conn, cursor, statement, parameters, context, executemany):
            statements.append(statement)

        event.listen(redispatch_app.engine.sync_engine, "before_cursor_execute", _record)
        try:
            response = redispatch_app.client.get(f"{BASE}/board", params={"run_id": run_id})
        finally:
            event.remove(
                redispatch_app.engine.sync_engine, "before_cursor_execute", _record
            )
        assert response.status_code == 200, response.text
        return [s for s in statements if _is_run_status_query(s)]

    def test_list_without_a_blocked_task_never_queries_hunt_runs(self, redispatch_app):
        client = redispatch_app.client
        run_id = _kick(client)["run"]["id"]
        _create_task(client, "proposed one", run_id)
        _create_task(client, "proposed two", run_id)
        _create_task(client, "proposed three", run_id)
        queries = self._run_status_queries_for_list(redispatch_app, run_id)
        listed = client.get(f"{BASE}/board", params={"run_id": run_id}).json()["data"]
        assert queries == []
        assert [
            (row["can_redispatch"], row["redispatch_blocked_reason"]) for row in listed
        ] == [(False, "Task is not blocked")] * 3

    def test_list_with_blocked_tasks_queries_hunt_runs_once_for_the_whole_list(
        self, redispatch_app
    ):
        client = redispatch_app.client
        run_id = _kick(client)["run"]["id"]
        first = _blocked_task(client, run_id, "blocked one")
        second = _blocked_task(client, run_id, "blocked two")
        _create_task(client, "proposed one", run_id)
        queries = self._run_status_queries_for_list(redispatch_app, run_id)
        listed = client.get(f"{BASE}/board", params={"run_id": run_id}).json()["data"]
        by_id = {row["id"]: row for row in listed}
        assert (len(queries), len(listed)) == (1, 3)
        assert (
            by_id[first]["can_redispatch"],
            by_id[first]["redispatch_blocked_reason"],
            by_id[second]["can_redispatch"],
            by_id[second]["redispatch_blocked_reason"],
        ) == (True, None, True, None)

    def test_list_with_many_blocked_tasks_is_still_one_query(self, redispatch_app):
        client = redispatch_app.client
        run_id = _kick(client)["run"]["id"]
        blocked = [_blocked_task(client, run_id, f"stuck {n}") for n in range(4)]
        _create_task(client, "proposed one", run_id)
        queries = self._run_status_queries_for_list(redispatch_app, run_id)
        listed = client.get(f"{BASE}/board", params={"run_id": run_id}).json()["data"]
        by_id = {row["id"]: row for row in listed}
        assert (len(queries), len(listed)) == (1, 5)
        assert len(by_id) == 5
        assert [
            (by_id[task_id]["can_redispatch"], by_id[task_id]["redispatch_blocked_reason"])
            for task_id in blocked
        ] == [(True, None)] * 4
        proposed_id = next(task_id for task_id in by_id if task_id not in blocked)
        assert (
            by_id[proposed_id]["can_redispatch"],
            by_id[proposed_id]["redispatch_blocked_reason"],
        ) == (False, "Task is not blocked")
