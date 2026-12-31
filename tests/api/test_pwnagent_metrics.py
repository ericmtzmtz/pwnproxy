"""REST contract of ``GET /api/v1/pwnagent/metrics`` (tasks.md 8.3, contract §5).

- same ``run_id`` rules as ``/state`` and ``/coverage``: an unknown ``run_id``
  is ``404``; omitted means the active run (``409`` with no active run);
  ``409`` with no active session.
- any token may read it, an ``agent`` token included.
- one exact assert over the whole response object per rule: counts by the
  role that works the task, reviews excluded from ``tasks``, a closed task
  with no result is ``unknown``, ``reviewed``/``refuted`` on the author (never
  the reviewer), ``reviewed: 0`` -> ``refuted_percent: null``, cost that
  cannot be separated is ``null`` (never ``0``), a proposal counts for the
  role that proposed it and its work for the role that works it, ``useful``
  drops a refuted candidate, a task of another run never counts.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.transport.rest.app import app

BASE = "/api/v1/pwnagent"
AGENT_TOKEN = "test-agent-token-metrics-1a2b3c4d5e6f"

_ZERO_TASKS = {
    "total": 0,
    "open": 0,
    "candidate": 0,
    "clean": 0,
    "partial": 0,
    "blocked": 0,
    "discarded": 0,
    "unknown": 0,
}


def _role(role: str, **overrides: object) -> dict:
    entry: dict[str, object] = {
        "role": role,
        "tasks": dict(_ZERO_TASKS),
        "cost": None,
        "cost_unknown_calls": None,
        "reviewed": 0,
        "refuted": 0,
        "refuted_percent": None,
        "proposals": {"proposed": 0, "approved": 0, "discarded": 0, "pending": 0, "useful": 0},
    }
    entry.update(overrides)
    return entry


def _tasks(**counts: int) -> dict[str, int]:
    merged = dict(_ZERO_TASKS)
    merged.update(counts)
    return merged


@pytest.fixture
def metrics_app(api_client, tmp_path, monkeypatch):
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}")
    agents = AgentsStorage(agents_engine)

    async def _init() -> None:
        await HuntStorage(engine).create_table()
        await PwnAgentStorage(engine).create_table()
        await agents.create_table()
        await agents.create_agent("api-audit", name="API Audit", enabled=True)
        await agents.create_agent("web-vulns", name="Web Vulns", enabled=True)
        await agents.create_agent("reviewer", name="Reviewer", enabled=True)
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    "CREATE TABLE IF NOT EXISTS flows (id INTEGER PRIMARY KEY, "
                    "method VARCHAR(16), url TEXT, status_code INTEGER, timestamp TEXT)"
                )
            )
            await conn.execute(
                text(
                    "INSERT INTO flows (id, method, url, status_code, timestamp) "
                    "VALUES (7, 'GET', 'http://a.example.com/x', 200, '2026-12-31T00:00:00Z')"
                )
            )

    asyncio.run(_init())
    sm = MagicMock()
    sm.has_active_session = True
    sm.active_name = "demo"
    sm.get_hunt_engine.return_value = engine
    sm.scope = ScopeConfig({"enabled": True, "in_scope": ["*"]})
    app.state.session_manager = sm
    app.state.agents_storage = agents
    with api_client(app) as client:
        yield SimpleNamespace(client=client, sm=sm, engine=engine, agents=agents, tmp_path=tmp_path)
    asyncio.run(agents_engine.dispose())
    asyncio.run(engine.dispose())
    for attribute in ("session_manager", "agents_storage", "hunt_engine"):
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)


@pytest.fixture
def agent_headers(tmp_path, monkeypatch):
    config_dir = tmp_path / "agent-config"
    config_dir.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    return {"Authorization": f"Bearer {AGENT_TOKEN}"}


def _kick(client) -> str:
    response = client.post(f"{BASE}/kick", json={"goal": "probe the shop"})
    assert response.status_code == 201, response.text
    return response.json()["run"]["id"]


def _board(client, run_id: str, **body) -> dict:
    payload = {"title": "work", "role": "api-audit", "run_id": run_id}
    payload.update(body)
    response = client.post(f"{BASE}/board", json=payload)
    assert response.status_code == 201, response.text
    return response.json()


def _move(client, task_id: str, **body) -> dict:
    response = client.patch(f"{BASE}/board/{task_id}", json=body)
    assert response.status_code == 200, response.text
    return response.json()


def _sql(engine, statement: str, params: dict | None = None) -> None:
    """Write one row straight to hunt.db: no public route sets ``result``."""

    async def _run() -> None:
        async with engine.begin() as conn:
            await conn.execute(text(statement), params or {})

    asyncio.run(_run())


def _record_usage(metrics_app, *, run_id: str, agent: str, cost_usd: float | None) -> None:
    """Append one ``ai_usage`` row in the app's temp config dir.

    The route reads the default ledger (``PWNPROXY_CONFIG_DIR/ai_usage.db``,
    a temp dir in this suite): writing through the same ``UsageLedger`` is
    what the production client does with the run id the loop stamps.
    """

    async def _run() -> None:
        from pwnproxy.ai.llm.models import LLMResponse
        from pwnproxy.ai.llm.usage import UsageLedger, default_ledger_engine

        ledger = UsageLedger(default_ledger_engine())
        await ledger.record_ok(
            LLMResponse(text="ok", provider="p", model="m", cost_usd=cost_usd),
            agent=agent,
            run_id=run_id,
        )

    asyncio.run(_run())


def _close_done(engine, task_id: str, result: str | None) -> None:
    """A task closed ``done`` with *result* (``None`` = an older row)."""
    _sql(
        engine,
        "UPDATE hunt_tasks SET status = 'done', result = :result WHERE id = :id",
        {"result": result, "id": task_id},
    )


class TestRunIdRules:
    def test_unknown_run_is_404(self, metrics_app):
        client = metrics_app.client
        _kick(client)
        response = client.get(f"{BASE}/metrics", params={"run_id": "nope"})
        assert (response.status_code, response.json()) == (
            404,
            {"detail": "Hunt run not found"},
        )

    def test_run_id_omitted_means_the_active_run(self, metrics_app):
        client = metrics_app.client
        run_id = _kick(client)
        response = client.get(f"{BASE}/metrics")
        assert response.status_code == 200, response.text
        assert response.json() == {"run_id": run_id, "roles": []}

    def test_no_active_run_and_no_run_id_is_409(self, metrics_app):
        client = metrics_app.client
        response = client.get(f"{BASE}/metrics")
        assert (response.status_code, response.json()) == (
            409,
            {"detail": "No active pwnagent run — kick one first"},
        )

    def test_agent_token_can_read(self, metrics_app, agent_headers):
        client = metrics_app.client
        run_id = _kick(client)
        response = client.get(
            f"{BASE}/metrics", params={"run_id": run_id}, headers=agent_headers
        )
        assert (response.status_code, response.json()) == (
            200,
            {"run_id": run_id, "roles": []},
        )

    def test_no_active_session_is_409(self, metrics_app):
        client = metrics_app.client
        metrics_app.sm.has_active_session = False
        response = client.get(f"{BASE}/metrics")
        assert response.status_code == 409, response.text


class TestMetricsRoute:
    def test_tasks_counted_by_the_role_that_works_them_reviews_excluded(self, metrics_app):
        client = metrics_app.client
        engine = metrics_app.engine
        run_id = _kick(client)
        open_task = _board(client, run_id)
        candidate = _board(client, run_id, title="candidate work")
        clean = _board(client, run_id, title="clean work", role="web-vulns")
        discarded = _board(client, run_id, title="discarded work")
        _move(client, discarded["id"], status="discarded", reason="duplicate")
        _close_done(engine, candidate["id"], "candidate")
        _close_done(engine, clean["id"], "clean")
        # An older row closed with no result recorded: the unknown bucket.
        legacy = _board(client, run_id, title="legacy work")
        _close_done(engine, legacy["id"], None)
        # A closed review: it never counts in tasks.
        review = _board(client, run_id, title="review it", role="reviewer")
        _sql(
            engine,
            "UPDATE hunt_tasks SET kind = 'review', status = 'done', "
            "parent_id = :parent, verdict = 'upheld' WHERE id = :id",
            {"parent": candidate["id"], "id": review["id"]},
        )

        response = client.get(f"{BASE}/metrics", params={"run_id": run_id})
        assert response.status_code == 200, response.text
        assert response.json() == {
            "run_id": run_id,
            "roles": [
                _role(
                    "api-audit",
                    tasks=_tasks(
                        total=4, open=1, candidate=1, discarded=1, unknown=1
                    ),
                    reviewed=1,
                    refuted=0,
                    refuted_percent=0.0,
                ),
                _role(
                    "web-vulns",
                    tasks=_tasks(total=1, clean=1),
                ),
            ],
        }
        assert open_task["status"] == "proposed"

    def test_reviews_attribute_to_the_author_and_a_refuted_one_is_counted(self, metrics_app):
        client = metrics_app.client
        engine = metrics_app.engine
        run_id = _kick(client)
        first = _board(client, run_id)
        second = _board(client, run_id)
        _close_done(engine, first["id"], "candidate")
        _close_done(engine, second["id"], "candidate")
        for parent, verdict in ((first["id"], "refuted"), (second["id"], "upheld")):
            review = _board(client, run_id, title="review", role="reviewer")
            _sql(
                engine,
                "UPDATE hunt_tasks SET kind = 'review', status = 'done', "
                "parent_id = :parent, verdict = :verdict WHERE id = :id",
                {"parent": parent, "verdict": verdict, "id": review["id"]},
            )

        response = client.get(f"{BASE}/metrics", params={"run_id": run_id})
        assert response.status_code == 200, response.text
        assert response.json() == {
            "run_id": run_id,
            "roles": [
                _role(
                    "api-audit",
                    tasks=_tasks(total=2, candidate=2),
                    reviewed=2,
                    refuted=1,
                    refuted_percent=50.0,
                )
            ],
        }

    def test_role_without_reviews_answers_a_null_percentage(self, metrics_app):
        client = metrics_app.client
        run_id = _kick(client)
        task = _board(client, run_id)
        _close_done(metrics_app.engine, task["id"], "clean")

        response = client.get(f"{BASE}/metrics", params={"run_id": run_id})
        assert response.status_code == 200, response.text
        assert response.json() == {
            "run_id": run_id,
            "roles": [
                _role(
                    "api-audit",
                    tasks=_tasks(total=1, clean=1),
                    reviewed=0,
                    refuted=0,
                    refuted_percent=None,
                )
            ],
        }

    def test_cost_is_null_when_it_cannot_be_separated_per_role(self, metrics_app):
        client = metrics_app.client
        run_id = _kick(client)
        task = _board(client, run_id)
        _close_done(metrics_app.engine, task["id"], "clean")

        response = client.get(f"{BASE}/metrics", params={"run_id": run_id})
        assert response.status_code == 200, response.text
        assert response.json() == {
            "run_id": run_id,
            "roles": [
                _role(
                    "api-audit",
                    tasks=_tasks(total=1, clean=1),
                    cost=None,
                    cost_unknown_calls=None,
                )
            ],
        }

    def test_a_task_of_another_run_never_counts(self, metrics_app):
        client = metrics_app.client
        engine = metrics_app.engine
        run_id = _kick(client)
        task = _board(client, run_id)
        _close_done(engine, task["id"], "candidate")
        # Close the first run, kick a second one: its own board is empty, and
        # the first run's closed work must not leak into either answer.
        _sql(engine, "UPDATE hunt_runs SET status = 'abandoned' WHERE id = :id", {"id": run_id})
        other_run = _kick(client)
        other_task = _board(client, other_run, title="other run work")
        _close_done(engine, other_task["id"], "clean")

        first = client.get(f"{BASE}/metrics", params={"run_id": run_id})
        second = client.get(f"{BASE}/metrics", params={"run_id": other_run})
        assert (first.status_code, first.json()) == (
            200,
            {
                "run_id": run_id,
                "roles": [
                    _role(
                        "api-audit",
                        tasks=_tasks(total=1, candidate=1),
                        reviewed=0,
                        refuted=0,
                        refuted_percent=None,
                    )
                ],
            },
        )
        assert (second.status_code, second.json()) == (
            200,
            {
                "run_id": other_run,
                "roles": [
                    _role(
                        "api-audit",
                        tasks=_tasks(total=1, clean=1),
                        reviewed=0,
                        refuted=0,
                        refuted_percent=None,
                    )
                ],
            },
        )

    def test_a_proposal_counts_for_the_proposer_and_its_work_for_the_worker(self, metrics_app):
        client = metrics_app.client
        engine = metrics_app.engine
        run_id = _kick(client)
        origin = _board(client, run_id, role="api-audit", host="a.example.com")
        _move(client, origin["id"], status="in_progress")
        lead = client.post(
            f"{BASE}/board/proposals",
            json={
                "origin_task_id": origin["id"],
                "suggested_role": "web-vulns",
                "title": "lead",
                "reason": "the endpoint leaked another user's email",
                "question": "does it read another user's record?",
                "evidence_flow_ids": [7],
                "host": "a.example.com",
            },
        )
        assert lead.status_code == 201, lead.text
        lead_id = lead.json()["id"]
        # The orchestrator dispatches the lead and the worker closes it as a
        # candidate, then the review refutes it.
        _move(client, lead_id, status="in_progress")
        _close_done(engine, lead_id, "candidate")
        refuted = _board(client, run_id, title="review", role="reviewer")
        _sql(
            engine,
            "UPDATE hunt_tasks SET kind = 'review', status = 'done', "
            "parent_id = :parent, verdict = 'refuted' WHERE id = :id",
            {"parent": lead_id, "id": refuted["id"]},
        )

        response = client.get(f"{BASE}/metrics", params={"run_id": run_id})
        assert response.status_code == 200, response.text
        assert response.json() == {
            "run_id": run_id,
            "roles": [
                _role(
                    "api-audit",
                    tasks=_tasks(total=1, open=1),
                    reviewed=0,
                    refuted=0,
                    refuted_percent=None,
                    proposals={
                        "proposed": 1,
                        "approved": 1,
                        "discarded": 0,
                        "pending": 0,
                        "useful": 0,
                    },
                ),
                _role(
                    "web-vulns",
                    tasks=_tasks(total=1, candidate=1),
                    reviewed=1,
                    refuted=1,
                    refuted_percent=100.0,
                ),
            ],
        }


class TestMetricsCostRoute:
    """The route reads the ledger by run id: exact per-role sums, null otherwise."""

    def test_this_runs_rows_sum_exactly_per_role_and_unknown_calls_count(self, metrics_app):
        client = metrics_app.client
        run_id = _kick(client)
        task = _board(client, run_id)
        _close_done(metrics_app.engine, task["id"], "clean")
        _record_usage(metrics_app, run_id=run_id, agent="api-audit", cost_usd=0.25)
        _record_usage(metrics_app, run_id=run_id, agent="api-audit", cost_usd=0.5)
        _record_usage(metrics_app, run_id=run_id, agent="api-audit", cost_usd=None)

        response = client.get(f"{BASE}/metrics", params={"run_id": run_id})
        assert (response.status_code, response.json()) == (
            200,
            {
                "run_id": run_id,
                "roles": [
                    _role(
                        "api-audit",
                        tasks=_tasks(total=1, clean=1),
                        cost=0.75,
                        cost_unknown_calls=1,
                    )
                ],
            },
        )

    def test_another_runs_rows_never_count_for_this_run(self, metrics_app):
        client = metrics_app.client
        run_id = _kick(client)
        task = _board(client, run_id)
        _close_done(metrics_app.engine, task["id"], "clean")
        _record_usage(metrics_app, run_id=run_id, agent="api-audit", cost_usd=0.25)
        _record_usage(metrics_app, run_id="another-run", agent="api-audit", cost_usd=99.0)

        response = client.get(f"{BASE}/metrics", params={"run_id": run_id})
        assert (response.status_code, response.json()) == (
            200,
            {
                "run_id": run_id,
                "roles": [
                    _role(
                        "api-audit",
                        tasks=_tasks(total=1, clean=1),
                        cost=0.25,
                        cost_unknown_calls=0,
                    )
                ],
            },
        )

    def test_a_run_from_before_the_ledger_carried_run_ids_answers_null(self, metrics_app):
        client = metrics_app.client
        run_id = _kick(client)
        task = _board(client, run_id)
        _close_done(metrics_app.engine, task["id"], "clean")
        # A legacy row with no run id: it cannot be attributed to this run.
        _record_usage(metrics_app, run_id="", agent="api-audit", cost_usd=5.0)

        response = client.get(f"{BASE}/metrics", params={"run_id": run_id})
        assert (response.status_code, response.json()) == (
            200,
            {
                "run_id": run_id,
                "roles": [
                    _role(
                        "api-audit",
                        tasks=_tasks(total=1, clean=1),
                        cost=None,
                        cost_unknown_calls=None,
                    )
                ],
            },
        )
