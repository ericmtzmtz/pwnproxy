"""Light board mode and task detail route (task 2c.1 / 2c.2, contract v1).

``GET /api/v1/pwnagent/board?summary=preview`` answers every task with its
``summary`` cut to the first :data:`PREVIEW_SUMMARY_CHARS` characters and
``summary_truncated`` saying whether characters were cut; without the
parameter the summary is whole and ``summary_truncated`` is ``false``. Any
other value of ``summary`` is a ``422``.

``GET /api/v1/pwnagent/board/{task_id}`` answers the same task object,
complete, in the ``{data}`` envelope of the sibling single-item reads.

Both routes share ONE serializer, so list and detail can never disagree, and
the preview mode adds no per-task query (proven with 1 and with 50 tasks).
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.reports import REPORT_ROLE, ReportService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.shared.findings.storage import FindingStorage
from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app

BASE = "/api/v1/pwnagent"
AGENT_TOKEN = "test-agent-token-board-preview-6b1f4c2a8e"

#: The contract's cut (characters, not bytes). Written here so no test reads
#: it back from the code under test.
PREVIEW_SUMMARY_CHARS = 300

#: A board task row in COMPLETE mode: the existing task shape plus the
#: truncation flag the light mode adds. Sorted; every board response row must
#: have exactly these keys.
TASK_KEYS = [
    "acceptance",
    "agent_state",
    "budget",
    "can_redispatch",
    "candidate_id",
    "closed_at",
    "created_at",
    "created_by",
    "criteria_result",
    "depth",
    "discard_reason",
    "evidence_task_ids",
    "expected",
    "host",
    "hypothesis",
    "id",
    "kind",
    "parent_id",
    "priority",
    "proposal",
    "question",
    "redispatch_blocked_reason",
    "report_id",
    "request",
    "result",
    "review",
    "review_requested",
    "role",
    "role_version",
    "run_id",
    "status",
    "summary",
    "summary_truncated",
    "title",
    "updated_at",
    "verdict",
    "verdict_reasons",
    "waiting",
]

#: The exact task a seeded row (see :func:`_seed_task`) serializes to.
SEEDED_TASK_TEMPLATE = {
    "acceptance": None,
    "agent_state": None,
    "budget": None,
    "can_redispatch": False,
    "candidate_id": None,
    "closed_at": "2026-12-02T00:00:00+00:00",
    "created_at": "2026-12-01T00:00:00+00:00",
    "created_by": "human",
    "criteria_result": None,
    "depth": 0,
    "discard_reason": None,
    "evidence_task_ids": None,
    "expected": None,
    "host": None,
    "hypothesis": None,
    "kind": "work",
    "parent_id": None,
    "priority": 50,
    "proposal": None,
    "question": None,
    "redispatch_blocked_reason": "Task is not blocked",
    "report_id": None,
    "request": None,
    "result": None,
    "review": None,
    "review_requested": False,
    "role": "pentest-discovery",
    "role_version": 1,
    "status": "done",
    "summary_truncated": False,
    "title": "seeded task",
    "updated_at": "2026-12-01T00:00:00+00:00",
    "verdict": None,
    "verdict_reasons": None,
    "waiting": None,
}


# ── Helpers ──────────────────────────────────────────────────────────────────


def _kick(client, **body):
    response = client.post(f"{BASE}/kick", json=body)
    assert response.status_code == 201, response.text
    return response.json()


def _make_task(client, title: str, *, run_id: str) -> str:
    response = client.post(
        f"{BASE}/board",
        json={"title": title, "role": "pentest-discovery", "run_id": run_id},
    )
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


def _seed_run_task(engine, run_id: str, task_id: str, summary: str | None = None) -> None:
    """A fresh ``running`` run plus one task of it (a second task in tests
    that already kicked their run: ``kick`` refuses a second active run)."""

    async def _go() -> None:
        await _seed_run(engine, run_id)
        await _seed_task(engine, task_id, run_id=run_id, summary=summary)

    asyncio.run(_go())


async def _seed_run(engine, run_id: str = "run-other") -> None:
    """A ``running`` hunt run row (the board's active run)."""
    async with engine.begin() as conn:
        await conn.execute(
            text(
                "INSERT INTO hunt_runs (id, origin, status, started_at, ended_at, "
                "model_policy, host_request_budget, summary) "
                "VALUES (:id, 'external', 'running', '2026-12-01T00:00:00+00:00', NULL, "
                "'{}', NULL, NULL)"
            ),
            {"id": run_id},
        )


async def _seed_task(
    engine,
    task_id: str,
    *,
    run_id: str,
    summary: str | None,
    role: str = "pentest-discovery",
) -> None:
    """Insert one ``hunt_tasks`` row with an exact summary (UTF-8, multi-byte)."""
    async with engine.begin() as conn:
        await conn.exec_driver_sql(
            "INSERT INTO hunt_tasks (id, run_id, title, role, role_version, host, "
            "question, hypothesis, request, expected, budget, status, priority, "
            "parent_id, created_by, created_at, updated_at, closed_at, summary, "
            "agent_state) VALUES (?, ?, 'seeded task', ?, 1, NULL, "
            "NULL, NULL, NULL, NULL, NULL, 'done', 50, NULL, 'human', "
            "'2026-12-01T00:00:00+00:00', '2026-12-01T00:00:00+00:00', "
            "'2026-12-02T00:00:00+00:00', ?, NULL)",
            (task_id, run_id, role, summary),
        )


async def _seed_many(engine, run_id: str, count: int) -> None:
    async with engine.begin() as conn:
        for index in range(count):
            await conn.exec_driver_sql(
                "INSERT INTO hunt_tasks (id, run_id, title, role, role_version, host, "
                "question, hypothesis, request, expected, budget, status, priority, "
                "parent_id, created_by, created_at, updated_at, closed_at, summary, "
                "agent_state) VALUES (?, ?, 'bulk', 'pentest-discovery', 1, NULL, "
                "NULL, NULL, NULL, NULL, NULL, 'proposed', 50, NULL, 'human', "
                "?, ?, NULL, ?, NULL)",
                (
                    f"{run_id}-bulk-{index:03d}",
                    run_id,
                    f"2026-12-01T00:00:{index % 60:02d}+00:00",
                    f"2026-12-01T00:00:{index % 60:02d}+00:00",
                    f"S{index:03d}-" + ("x" * 400),
                ),
            )


def _seeded(task_id: str, run_id: str, summary: str | None, **overrides) -> dict:
    """The exact serialized task of a :func:`_seed_task` row."""
    return {
        **SEEDED_TASK_TEMPLATE,
        "id": task_id,
        "run_id": run_id,
        "summary": summary,
        **overrides,
    }


# ── Fixtures ─────────────────────────────────────────────────────────────────


@pytest.fixture
def board_app(api_client, tmp_path):
    """The real API app over a fresh session database (hunt + pwnagent + reports)."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    scanner_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'scanner.db').as_posix()}"
    )

    async def _prepare() -> None:
        await HuntStorage(engine).create_table()
        await PwnAgentStorage(engine).create_table()
        await FindingStorage(scanner_engine).create_table()
        await ReportService(engine).prepare()

    asyncio.run(_prepare())
    sm = MagicMock()
    sm.has_active_session = True
    sm.active_name = "demo"
    sm.get_hunt_engine.return_value = engine
    sm.scope = ScopeConfig({"enabled": True, "in_scope": ["*"]})
    app.state.session_manager = sm
    app.state.hook_bus = HookBus()
    with api_client(app) as client:
        yield SimpleNamespace(
            client=client,
            sm=sm,
            engine=engine,
            scanner_engine=scanner_engine,
            tmp_path=tmp_path,
        )
    asyncio.run(engine.dispose())
    asyncio.run(scanner_engine.dispose())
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


def _board(harness, **params):
    return harness.client.get(f"{BASE}/board", params=params)


def _detail(harness, task_id):
    return harness.client.get(f"{BASE}/board/{task_id}")


# ── Preview truncation (2c.1) ────────────────────────────────────────────────


class TestSummaryPreview:
    def test_299_characters_is_whole_and_not_truncated(self, board_app):
        run_id = _kick(board_app.client)["run"]["id"]
        summary = "a" * (PREVIEW_SUMMARY_CHARS - 1)
        asyncio.run(_seed_task(board_app.engine, "task-299", run_id=run_id, summary=summary))

        response = _board(board_app, run_id=run_id, summary="preview")
        assert (response.status_code, response.json()) == (
            200,
            {"data": [_seeded("task-299", run_id, summary)]},
        )

    def test_300_characters_is_whole_and_not_truncated(self, board_app):
        run_id = _kick(board_app.client)["run"]["id"]
        summary = "b" * PREVIEW_SUMMARY_CHARS
        asyncio.run(_seed_task(board_app.engine, "task-300", run_id=run_id, summary=summary))

        response = _board(board_app, run_id=run_id, summary="preview")
        assert (response.status_code, response.json()) == (
            200,
            {"data": [_seeded("task-300", run_id, summary)]},
        )

    def test_301_characters_is_cut_to_300_and_truncated(self, board_app):
        run_id = _kick(board_app.client)["run"]["id"]
        summary = "c" * (PREVIEW_SUMMARY_CHARS + 1)
        asyncio.run(_seed_task(board_app.engine, "task-301", run_id=run_id, summary=summary))

        response = _board(board_app, run_id=run_id, summary="preview")
        assert (response.status_code, response.json()) == (
            200,
            {
                "data": [
                    _seeded(
                        "task-301",
                        run_id,
                        "c" * PREVIEW_SUMMARY_CHARS,
                        summary_truncated=True,
                    )
                ]
            },
        )

    def test_multibyte_text_is_cut_by_characters_not_bytes(self, board_app):
        """301 two-byte characters (602 UTF-8 bytes) cut to 300 characters."""
        run_id = _kick(board_app.client)["run"]["id"]
        summary = "á" * (PREVIEW_SUMMARY_CHARS + 1)
        assert len(summary.encode("utf-8")) == 602
        asyncio.run(_seed_task(board_app.engine, "task-wide", run_id=run_id, summary=summary))

        response = _board(board_app, run_id=run_id, summary="preview")
        assert (response.status_code, response.json()) == (
            200,
            {
                "data": [
                    _seeded(
                        "task-wide",
                        run_id,
                        "á" * PREVIEW_SUMMARY_CHARS,
                        summary_truncated=True,
                    )
                ]
            },
        )

    def test_300_multibyte_characters_is_not_truncated(self, board_app):
        run_id = _kick(board_app.client)["run"]["id"]
        summary = "é" * PREVIEW_SUMMARY_CHARS
        asyncio.run(_seed_task(board_app.engine, "task-wide-300", run_id=run_id, summary=summary))

        response = _board(board_app, run_id=run_id, summary="preview")
        assert (response.status_code, response.json()) == (
            200,
            {"data": [_seeded("task-wide-300", run_id, summary)]},
        )

    def test_null_summary_stays_null_and_not_truncated(self, board_app):
        run_id = _kick(board_app.client)["run"]["id"]
        asyncio.run(_seed_task(board_app.engine, "task-null", run_id=run_id, summary=None))

        response = _board(board_app, run_id=run_id, summary="preview")
        assert (response.status_code, response.json()) == (
            200,
            {"data": [_seeded("task-null", run_id, None)]},
        )

    def test_without_parameter_summary_is_whole_and_flag_is_false(self, board_app):
        run_id = _kick(board_app.client)["run"]["id"]
        summary = "d" * 4096
        asyncio.run(_seed_task(board_app.engine, "task-explicit", run_id=run_id, summary=summary))

        response = _board(board_app, run_id=run_id)
        assert (response.status_code, response.json()) == (
            200,
            {"data": [_seeded("task-explicit", run_id, summary)]},
        )

    def test_without_parameter_every_task_carries_summary_truncated_false(self, board_app):
        run_id = _kick(board_app.client)["run"]["id"]
        asyncio.run(_seed_task(board_app.engine, "task-long", run_id=run_id, summary="e" * 700))
        _make_task(board_app.client, "plain", run_id=run_id)

        response = _board(board_app, run_id=run_id)
        assert response.status_code == 200, response.text
        rows = response.json()["data"]
        assert [(row["summary"], row["summary_truncated"]) for row in rows] == [
            ("e" * 700, False),
            (None, False),
        ]

    def test_task_keys_are_the_board_contract_in_both_modes(self, board_app):
        run_id = _kick(board_app.client)["run"]["id"]
        asyncio.run(_seed_task(board_app.engine, "task-keys", run_id=run_id, summary="f" * 900))

        preview = _board(board_app, run_id=run_id, summary="preview")
        full = _board(board_app, run_id=run_id)
        assert (preview.status_code, full.status_code) == (200, 200)
        assert (sorted(preview.json()["data"][0]), sorted(full.json()["data"][0])) == (
            TASK_KEYS,
            TASK_KEYS,
        )

    def test_preview_keeps_the_existing_filters(self, board_app):
        run_id = _kick(board_app.client)["run"]["id"]
        asyncio.run(_seed_task(board_app.engine, "task-done", run_id=run_id, summary="g" * 500))
        _make_task(board_app.client, "proposed task", run_id=run_id)  # status proposed, no summary

        response = _board(board_app, run_id=run_id, status="done", summary="preview")
        assert (response.status_code, response.json()) == (
            200,
            {
                "data": [
                    _seeded(
                        "task-done",
                        run_id,
                        "g" * PREVIEW_SUMMARY_CHARS,
                        summary_truncated=True,
                    )
                ]
            },
        )

    def test_preview_without_run_id_uses_the_active_run(self, board_app):
        run_id = _kick(board_app.client)["run"]["id"]
        task_id = _make_task(board_app.client, "only task", run_id=run_id)
        asyncio.run(
            _seed_task(board_app.engine, "task-long", run_id="_", summary="h" * 400)
        )

        response = _board(board_app, summary="preview")
        assert response.status_code == 200, response.text
        assert [t["id"] for t in response.json()["data"]] == [task_id]

    @pytest.mark.parametrize("value", ["full", "PREVIEW", "preview ", "previews", "1", ""])
    def test_any_other_summary_value_is_422(self, board_app, value):
        run_id = _kick(board_app.client)["run"]["id"]
        response = _board(board_app, run_id=run_id, summary=value)
        assert response.status_code == 422, response.text

    def test_preview_without_active_session_is_409(self, board_app):
        board_app.sm.has_active_session = False
        response = _board(board_app, summary="preview")
        assert response.status_code == 409, response.text

    def test_preview_without_token_is_401(self, board_app):
        response = TestClient(app).get(f"{BASE}/board", params={"summary": "preview"})
        assert (response.status_code, response.json()) == (
            401,
            {"detail": "Missing or invalid API token"},
        )

    def test_preview_with_agent_token_is_allowed(self, board_app, agent_headers):
        run_id = _kick(board_app.client)["run"]["id"]
        asyncio.run(_seed_task(board_app.engine, "task-agent", run_id=run_id, summary="i" * 500))

        response = board_app.client.get(
            f"{BASE}/board",
            params={"run_id": run_id, "summary": "preview"},
            headers=agent_headers,
        )
        assert (response.status_code, response.json()) == (
            200,
            {
                "data": [
                    _seeded(
                        "task-agent",
                        run_id,
                        "i" * PREVIEW_SUMMARY_CHARS,
                        summary_truncated=True,
                    )
                ]
            },
        )


# ── Detail route (2c.2) ──────────────────────────────────────────────────────


class TestBoardTaskDetail:
    def test_detail_answers_the_complete_task(self, board_app):
        run_id = _kick(board_app.client)["run"]["id"]
        summary = "j" * 900
        asyncio.run(_seed_task(board_app.engine, "task-detail", run_id=run_id, summary=summary))

        response = _detail(board_app, "task-detail")
        assert (response.status_code, response.json()) == (
            200,
            {"data": _seeded("task-detail", run_id, summary)},
        )

    def test_detail_carries_report_id(self, board_app):
        run_id = _kick(board_app.client)["run"]["id"]
        # The report's agent must be the task's own role: a pentest-report task.
        asyncio.run(
            _seed_task(
                board_app.engine,
                "report-owner",
                run_id=run_id,
                summary=None,
                role=REPORT_ROLE,
            )
        )
        saved = board_app.client.post(
            f"{BASE}/reports",
            json={
                "title": "SQL injection on /search",
                "markdown": "# Finding\n\nbody",
                "finding_ids": [],
                "run_id": run_id,
                "task_id": "report-owner",
                "agent": REPORT_ROLE,
            },
        )
        assert saved.status_code == 201, saved.text

        detail = _detail(board_app, "report-owner").json()["data"]
        assert (detail["report_id"], detail["role"]) == (saved.json()["id"], REPORT_ROLE)

    def test_detail_without_active_session_is_409(self, board_app):
        board_app.sm.has_active_session = False
        response = _detail(board_app, "whatever")
        assert response.status_code == 409, response.text

    def test_detail_unknown_task_is_404(self, board_app):
        run_id = _kick(board_app.client)["run"]["id"]
        _make_task(board_app.client, "known", run_id=run_id)
        response = _detail(board_app, "no-such-task")
        assert (response.status_code, response.json()) == (
            404,
            {"detail": "Task not found"},
        )

    def test_detail_without_token_is_401(self, board_app):
        response = TestClient(app).get(f"{BASE}/board/some-task")
        assert (response.status_code, response.json()) == (
            401,
            {"detail": "Missing or invalid API token"},
        )

    def test_detail_with_agent_token_is_allowed(self, board_app, agent_headers):
        run_id = _kick(board_app.client)["run"]["id"]
        task_id = _make_task(board_app.client, "readable", run_id=run_id)

        response = board_app.client.get(f"{BASE}/board/{task_id}", headers=agent_headers)
        assert response.status_code == 200, response.text
        assert response.json()["data"]["id"] == task_id

    def test_detail_does_not_shadow_the_patch_route(self, board_app):
        run_id = _kick(board_app.client)["run"]["id"]
        task_id = _make_task(board_app.client, "movable", run_id=run_id)
        patched = board_app.client.patch(f"{BASE}/board/{task_id}", json={"status": "in_progress"})
        assert (patched.status_code, patched.json()["status"]) == (200, "in_progress")


class TestEveryBoardRouteSharesTheShape:
    """POST /board and PATCH /board/{task_id} answer the SAME task object the
    list and the detail do (one serializer for every board route)."""

    def _created_task(self, board_app, run_id: str, title: str):
        response = board_app.client.post(
            f"{BASE}/board",
            json={"title": title, "role": "pentest-discovery", "run_id": run_id},
        )
        assert response.status_code == 201, response.text
        return response

    def test_post_board_answers_the_same_shape_as_the_detail(self, board_app):
        run_id = _kick(board_app.client)["run"]["id"]
        created = self._created_task(board_app, run_id, "created task")
        body = created.json()
        detail = _detail(board_app, body["id"]).json()["data"]
        assert (sorted(body), body["summary"], body["summary_truncated"]) == (
            TASK_KEYS,
            None,
            False,
        )
        assert body == detail

    def test_patch_board_answers_the_same_shape_as_the_detail(self, board_app):
        run_id = _kick(board_app.client)["run"]["id"]
        created = self._created_task(board_app, run_id, "patched task").json()
        patched = board_app.client.patch(
            f"{BASE}/board/{created['id']}", json={"status": "in_progress", "priority": 7}
        )
        assert patched.status_code == 200, patched.text
        body = patched.json()
        detail = _detail(board_app, created["id"]).json()["data"]
        assert (sorted(body), body["status"], body["priority"], body["summary_truncated"]) == (
            TASK_KEYS,
            "in_progress",
            7,
            False,
        )
        assert body == detail

    def test_list_create_patch_and_detail_all_carry_the_flag(self, board_app):
        """The exact line CI checks: the list row equals the POST row (both
        carry ``summary_truncated: false``)."""
        run_id = _kick(board_app.client)["run"]["id"]
        created = self._created_task(board_app, run_id, "one task").json()
        listed = _board(board_app, run_id=run_id, status="proposed").json()
        patched = board_app.client.patch(
            f"{BASE}/board/{created['id']}", json={"priority": 5}
        ).json()
        assert (listed, patched["summary_truncated"]) == (
            {"data": [created]},
            False,
        )


class TestDetailSessionIsolation:
    def test_task_of_another_session_is_404_in_the_active_session(self, board_app):
        """A task id that exists only in a *different* session's hunt.db."""
        other_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(board_app.tmp_path / 'other.db').as_posix()}"
        )

        async def _seed_other() -> None:
            await HuntStorage(other_engine).create_table()
            await PwnAgentStorage(other_engine).create_table()
            await _seed_run(other_engine, "r")
            await _seed_task(other_engine, "foreign-task", run_id="r", summary="elsewhere")

        asyncio.run(_seed_other())
        try:
            run_id = _kick(board_app.client)["run"]["id"]
            _make_task(board_app.client, "in-session", run_id=run_id)
            response = _detail(board_app, "foreign-task")
            assert (response.status_code, response.json()) == (
                404,
                {"detail": "Task not found"},
            )
        finally:
            asyncio.run(other_engine.dispose())

    def test_task_of_another_run_in_the_same_session_is_still_readable(self, board_app):
        """The detail is by task id inside the session (the route has no run parameter)."""
        _kick(board_app.client)
        _seed_run_task(board_app.engine, "run-other", "other-run-task", "elsewhere")

        response = _detail(board_app, "other-run-task")
        assert (response.status_code, response.json()) == (
            200,
            {"data": _seeded("other-run-task", "run-other", "elsewhere")},
        )


# ── One serializer: list and detail agree ────────────────────────────────────


class TestListAndDetailAgree:
    def test_preview_list_is_the_detail_with_summary_cut(self, board_app):
        run_id = _kick(board_app.client)["run"]["id"]
        summary = "k" * 750
        asyncio.run(_seed_task(board_app.engine, "task-agree", run_id=run_id, summary=summary))

        listed = _board(board_app, run_id=run_id, summary="preview").json()["data"][0]
        full = _board(board_app, run_id=run_id).json()["data"][0]
        detail = _detail(board_app, "task-agree").json()["data"]

        assert listed == {
            **detail,
            "summary": "k" * PREVIEW_SUMMARY_CHARS,
            "summary_truncated": True,
        }
        assert full == detail

    def test_detail_with_no_summary_matches_both_list_modes(self, board_app):
        run_id = _kick(board_app.client)["run"]["id"]
        asyncio.run(_seed_task(board_app.engine, "task-empty", run_id=run_id, summary=None))

        listed = _board(board_app, run_id=run_id, summary="preview").json()["data"][0]
        full = _board(board_app, run_id=run_id).json()["data"][0]
        detail = _detail(board_app, "task-empty").json()["data"]
        assert (listed, full, detail) == (detail, detail, detail)


# ── No per-task query in preview mode ────────────────────────────────────────


class TestPreviewQueryBudget:
    """The preview mode must not add a query per task: 1 and 50 tasks cost the
    same number of statements on the session database.

    The complete mode's ``hunt_reports`` lookup is one grouped ``IN`` query for
    any number of tasks; the preview mode must not query anything per task.
    """

    def _statements_for(
        self, board_app, *, count: int, preview: bool, run_id: str = "bulk-run"
    ) -> list[str]:
        statements: list[str] = []

        def _before(conn, cursor, statement, parameters, context, executemany):
            statements.append(statement)

        asyncio.run(_seed_run(board_app.engine, run_id))
        asyncio.run(_seed_many(board_app.engine, run_id, count))
        statements.clear()
        event.listen(board_app.engine.sync_engine, "before_cursor_execute", _before)
        try:
            params: dict[str, str] = {"run_id": run_id}
            if preview:
                params["summary"] = "preview"
            response = _board(board_app, **params)
        finally:
            event.remove(board_app.engine.sync_engine, "before_cursor_execute", _before)
        assert response.status_code == 200, response.text
        assert len(response.json()["data"]) == count
        return list(statements)

    def test_preview_costs_the_same_with_1_and_with_50_tasks(self, board_app):
        one = self._statements_for(board_app, count=1, preview=True, run_id="run-1")
        fifty = self._statements_for(board_app, count=50, preview=True, run_id="run-50")
        assert (len(one), len(fifty)) == (len(one), len(one))

    def test_full_mode_also_stays_constant_with_1_and_with_50_tasks(self, board_app):
        one = self._statements_for(board_app, count=1, preview=False, run_id="run-1")
        fifty = self._statements_for(board_app, count=50, preview=False, run_id="run-50")
        assert (len(one), len(fifty)) == (len(one), len(one))

    def test_preview_runs_no_per_task_report_lookup(self, board_app):
        """The report link is ONE grouped lookup for all tasks -- the preview
        mode never turns it into a query per task (1 with 1 task, 1 with 50)."""
        one = self._statements_for(board_app, count=1, preview=True, run_id="run-1")
        fifty = self._statements_for(board_app, count=50, preview=True, run_id="run-50")
        assert (
            len([s for s in one if "hunt_reports" in s]),
            len([s for s in fifty if "hunt_reports" in s]),
        ) == (1, 1)

    def test_full_mode_costs_the_same_as_preview_with_1_and_with_50(self, board_app):
        """The light mode is not cheaper by dropping work the complete mode
        needs: both modes cost exactly the same statements, at 1 and at 50."""
        one_preview = len(
            self._statements_for(board_app, count=1, preview=True, run_id="run-1")
        )
        one_full = len(
            self._statements_for(board_app, count=1, preview=False, run_id="run-2")
        )
        fifty_preview = len(
            self._statements_for(board_app, count=50, preview=True, run_id="run-50")
        )
        fifty_full = len(
            self._statements_for(board_app, count=50, preview=False, run_id="run-51")
        )
        assert (one_preview, one_full, fifty_preview, fifty_full) == (
            one_preview,
            one_preview,
            one_preview,
            one_preview,
        )

    def test_preview_costs_no_extra_statement_per_task_at_50(self, board_app):
        """The whole 50-task preview stays below one statement per task."""
        fifty = self._statements_for(board_app, count=50, preview=True, run_id="run-50")
        assert len(fifty) < 50
