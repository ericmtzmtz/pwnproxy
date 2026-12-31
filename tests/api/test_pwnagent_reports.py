"""REST contract tests for the saved reports (D13, contract v1).

Three read routes under ``/api/v1/pwnagent/reports`` plus the tool's write
route (``POST /`` with the same path):

* ``GET /`` -- ``{"items": [Resumen], "total": n}``, newest first, latest
  version only, ``limit`` 1..200 (default 50), ``offset`` >= 0;
* ``GET /{id}`` -- Resumen plus ``markdown`` and ``versions``;
* ``GET /{id}/download`` -- ``text/markdown; charset=utf-8``, an attachment
  named ``pwnagent-report-<id>.md``, ``X-Content-Type-Options: nosniff``.

Gates mirror the siblings (``pwnagent_lessons``/``pwnagent``): reads accept
either token (``agent`` or ``full``), a missing token is the fixed ``401``,
``404`` when the report is not in the ACTIVE session and ``409`` with no
active session; the body's own ``422`` beats everything else.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.hunt.storage import HuntStorage, utc_now_iso
from pwnproxy.services.pwnagent.reports import (
    MAX_MARKDOWN_BYTES,
    REPORT_ROLE,
    VALIDATION_CONFIRMED,
    VALIDATION_UNVALIDATED,
    ReportService,
)
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.shared.findings.storage import FindingStorage
from pwnproxy.transport.rest.app import app

BASE = "/api/v1/pwnagent/reports"
AGENT_TOKEN = "test-agent-token-reports-3c8f2a1b9d"


async def _seed_task_row(
    engine, task_id: str, *, run_id: str = "run-1", role: str = REPORT_ROLE
) -> None:
    """Insert one ``hunt_tasks`` row (the authorship a save is validated against)."""
    async with engine.begin() as conn:
        await conn.exec_driver_sql(
            "INSERT INTO hunt_tasks (id, run_id, title, role, role_version, host, "
            "question, hypothesis, request, expected, budget, status, priority, "
            "parent_id, created_by, created_at, updated_at, closed_at, summary, "
            "agent_state) VALUES (?, ?, 'T', ?, 1, NULL, NULL, NULL, NULL, NULL, NULL, "
            "'in_progress', 50, NULL, 'human', '2026-12-01T00:00:00+00:00', "
            "'2026-12-01T00:00:00+00:00', NULL, 'report body', NULL)",
            (task_id, run_id, role),
        )


@pytest.fixture
def reports_app(api_client, tmp_path):
    """The real API app over a fresh session database (hunt + pwnagent + scanner)."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    scanner_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'scanner.db').as_posix()}"
    )
    findings = FindingStorage(scanner_engine)

    async def _prepare() -> None:
        await HuntStorage(engine).create_table()
        await PwnAgentStorage(engine).create_table()
        await findings.create_table()
        await ReportService(engine).prepare()
        async with engine.begin() as conn:
            await conn.exec_driver_sql(
                "INSERT INTO hunt_runs (id, origin, status, started_at, ended_at, "
                "model_policy, host_request_budget, summary) "
                "VALUES ('run-1', 'external', 'running', ?, NULL, '{}', NULL, NULL)",
                (utc_now_iso(),),
            )
        # The default authorship of ``_save`` must be a real task of the
        # session: the service refuses a task that does not exist.
        await _seed_task_row(engine, "task-1")

    asyncio.run(_prepare())
    manager = SimpleNamespace(
        has_active_session=True,
        active_name="demo",
        get_hunt_engine=lambda: engine,
        get_scanner_engine=lambda: scanner_engine,
    )
    app.state.session_manager = manager
    app.state.hunt_engine = engine
    with api_client(app) as client:
        yield SimpleNamespace(
            client=client,
            engine=engine,
            scanner_engine=scanner_engine,
            findings=findings,
            manager=manager,
        )
    asyncio.run(engine.dispose())
    asyncio.run(scanner_engine.dispose())
    for attribute in ("session_manager", "hunt_engine"):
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


def _save(client, **body):
    payload = {
        "title": "SQL injection on /search",
        "markdown": "# Finding\n\nbody",
        "finding_ids": [],
        "run_id": "run-1",
        "task_id": "task-1",
        "agent": REPORT_ROLE,
    }
    payload.update(body)
    return client.post(BASE, json=payload)


def _add_finding(harness, *, confidence="tentative", verdict=None, seq=0):
    async def _go() -> int:
        async with harness.scanner_engine.begin() as conn:
            await conn.exec_driver_sql(
                "INSERT INTO findings (scanner, url, method, param_name, param_location, "
                "technique, severity, confidence, payload, evidence, extra, fingerprint, "
                "occurrences) VALUES ('sqli', 'http://h/v', 'GET', 'q', 'query', 'error', "
                "'high', ?, 'p', 'e', '{}', ?, 1)",
                (confidence, f"fp-rest-{seq}-{confidence}-{verdict}"),
            )
            result = await conn.exec_driver_sql("SELECT last_insert_rowid()")
            finding_id = int(result.fetchone()[0])
        if verdict is not None:
            await harness.findings.set_triage(finding_id, verdict, "manual", 0.5, "r")
        return finding_id

    return asyncio.run(_go())


# ── Gates ────────────────────────────────────────────────────────────────────


class TestGates:
    def test_no_token_is_401_on_the_listing(self, reports_app):
        response = TestClient(app).get(BASE)
        assert (response.status_code, response.json()) == (
            401,
            {"detail": "Missing or invalid API token"},
        )

    def test_no_token_is_401_on_detail_and_download(self, reports_app):
        saved = _save(reports_app.client).json()
        for suffix in ("", "/download"):
            response = TestClient(app).get(f"{BASE}/{saved['id']}{suffix}")
            assert (response.status_code, response.json()) == (
                401,
                {"detail": "Missing or invalid API token"},
            )

    def test_agent_token_can_list_read_and_download(self, reports_app, agent_headers):
        saved = _save(reports_app.client).json()
        listed = reports_app.client.get(BASE, headers=agent_headers)
        assert listed.status_code == 200, listed.text
        assert listed.json()["total"] == 1
        detail = reports_app.client.get(f"{BASE}/{saved['id']}", headers=agent_headers)
        assert (detail.status_code, detail.json()["markdown"]) == (200, "# Finding\n\nbody")
        download = reports_app.client.get(
            f"{BASE}/{saved['id']}/download", headers=agent_headers
        )
        assert download.status_code == 200

    def test_no_active_session_is_409(self, reports_app):
        reports_app.manager.has_active_session = False
        assert (reports_app.client.get(BASE)).status_code == 409
        assert reports_app.client.get(f"{BASE}/1").status_code == 409
        assert reports_app.client.get(f"{BASE}/1/download").status_code == 409
        assert _save(reports_app.client).status_code == 409

    def test_unknown_report_is_404(self, reports_app):
        assert reports_app.client.get(f"{BASE}/999").status_code == 404
        assert reports_app.client.get(f"{BASE}/999/download").status_code == 404

    def test_listing_of_an_empty_session_is_empty(self, reports_app):
        response = reports_app.client.get(BASE)
        assert (response.status_code, response.json()) == (200, {"items": [], "total": 0})

    def test_malformed_body_is_422(self, reports_app):
        assert reports_app.client.post(BASE, json={"title": ""}).status_code == 422
        assert reports_app.client.post(BASE, json={"markdown": "x"}).status_code == 422

    def test_over_cap_markdown_is_422_with_a_clear_message(self, reports_app):
        body = "a" * (MAX_MARKDOWN_BYTES + 1)
        response = _save(reports_app.client, markdown=body)
        assert (response.status_code, response.json()["detail"]) == (
            422,
            f"markdown is {MAX_MARKDOWN_BYTES + 1} bytes (UTF-8); the limit is "
            f"{MAX_MARKDOWN_BYTES} bytes",
        )

    def test_unknown_finding_id_is_422(self, reports_app):
        response = _save(reports_app.client, finding_ids=[7])
        assert (response.status_code, response.json()["detail"]) == (
            422,
            "unknown finding_id(s): 7",
        )

    def test_replaces_report_of_another_run_is_422(self, reports_app):
        asyncio.run(_seed_task_row(reports_app.engine, "task-run-2", run_id="run-2"))
        first = _save(reports_app.client, run_id="run-1").json()
        response = _save(
            reports_app.client,
            run_id="run-2",
            task_id="task-run-2",
            replaces_report_id=first["id"],
        )
        assert (response.status_code, response.json()["detail"]) == (
            422,
            f"Report {first['id']} belongs to another run and cannot be replaced",
        )

    def test_replaces_unknown_report_is_404(self, reports_app):
        assert _save(reports_app.client, replaces_report_id=999).status_code == 404

    @pytest.mark.parametrize("limit", [0, 201])
    def test_limit_out_of_range_is_422(self, reports_app, limit):
        assert reports_app.client.get(BASE, params={"limit": limit}).status_code == 422

    def test_unknown_task_is_422(self, reports_app):
        response = _save(reports_app.client, task_id="no-such-task")
        assert (response.status_code, response.json()["detail"]) == (
            422,
            "unknown task_id: no-such-task",
        )

    def test_task_of_another_run_is_422(self, reports_app):
        response = _save(reports_app.client, run_id="run-2", task_id="task-1")
        assert response.status_code == 422
        assert response.json()["detail"] == (
            "task_id task-1 belongs to another run and cannot be used here"
        )

    def test_agent_that_does_not_match_the_task_role_is_422(self, reports_app):
        response = _save(reports_app.client, agent="api-audit")
        assert (response.status_code, response.json()["detail"]) == (
            422,
            "agent api-audit does not match the role of task task-1",
        )

    @pytest.mark.parametrize("field", ["run_id", "task_id", "agent"])
    def test_authorship_fields_are_required_and_not_empty(self, reports_app, field):
        payload = {
            "title": "t",
            "markdown": "m",
            "run_id": "run-1",
            "task_id": "task-1",
            "agent": REPORT_ROLE,
        }
        missing = {key: value for key, value in payload.items() if key != field}
        empty = {**payload, field: ""}
        null = {**payload, field: None}
        for body in (missing, empty, null):
            response = reports_app.client.post(BASE, json=body)
            assert response.status_code == 422, (field, body, response.text)
        # The same body WITH the field works.
        assert _save(reports_app.client).status_code == 201

    def test_validation_cannot_be_sent_in_the_body(self, reports_app):
        response = reports_app.client.post(
            BASE,
            json={
                "title": "t",
                "markdown": "m",
                "run_id": "run-1",
                "task_id": "task-1",
                "agent": REPORT_ROLE,
                "validation": "confirmed",
            },
        )
        assert response.status_code == 422

    def test_secret_is_redacted_server_side_on_the_write_route(self, reports_app):
        response = _save(
            reports_app.client,
            markdown="Authorization: Bearer SECRET-TOKEN-abc123\nbody",
        )
        saved = response.json()
        detail = reports_app.client.get(f"{BASE}/{saved['id']}").json()
        assert "SECRET-TOKEN-abc123" not in detail["markdown"]
        assert detail["markdown"] == "Authorization: Bearer [redacted]\nbody"

    def test_save_without_token_is_401(self, reports_app):
        response = TestClient(app).post(
            BASE,
            json={
                "title": "t",
                "markdown": "m",
                "run_id": "run-1",
                "task_id": "task-1",
                "agent": REPORT_ROLE,
            },
        )
        assert (response.status_code, response.json()) == (
            401,
            {"detail": "Missing or invalid API token"},
        )


# ── Listing, pagination, total ───────────────────────────────────────────────


class TestListing:
    def test_listing_shows_latest_version_only_and_a_total(self, reports_app):
        first = _save(reports_app.client, title="one").json()
        _save(reports_app.client, title="one v2", replaces_report_id=first["id"])
        _save(reports_app.client, title="two")
        response = reports_app.client.get(BASE)
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["total"] == 2
        assert [item["title"] for item in body["items"]] == ["two", "one v2"]
        assert [item["version"] for item in body["items"]] == [1, 2]

    def test_pagination_keeps_the_total(self, reports_app):
        for index in range(3):
            _save(reports_app.client, title=f"report {index}")
        page = reports_app.client.get(BASE, params={"limit": 1, "offset": 1}).json()
        assert page["total"] == 3
        assert len(page["items"]) == 1
        assert page["items"][0]["title"] == "report 1"

    def test_run_filter(self, reports_app):
        asyncio.run(_seed_task_row(reports_app.engine, "task-run-2", run_id="run-2"))
        _save(reports_app.client, run_id="run-1", title="in run 1")
        _save(
            reports_app.client, run_id="run-2", task_id="task-run-2", title="in run 2"
        )
        filtered = reports_app.client.get(BASE, params={"run_id": "run-2"}).json()
        assert (filtered["total"], [item["title"] for item in filtered["items"]]) == (
            1,
            ["in run 2"],
        )

    def test_summary_shape_is_the_contract_v1(self, reports_app):
        saved = _save(reports_app.client, finding_ids=[]).json()
        item = reports_app.client.get(BASE).json()["items"][0]
        assert set(item) == {
            "id",
            "version",
            "title",
            "run_id",
            "task_id",
            "agent",
            "created_at",
            "finding_ids",
            "source",
            "validation",
            "validation_label",
            "may_be_truncated",
        }
        assert (item["id"], item["version"], item["source"]) == (saved["id"], 1, "tool")
        assert (item["validation"], item["validation_label"]) == (
            VALIDATION_UNVALIDATED,
            "Not validated",
        )


# ── Detail and download ──────────────────────────────────────────────────────


class TestDetailAndDownload:
    def test_detail_includes_markdown_and_versions(self, reports_app):
        first = _save(reports_app.client, markdown="v1").json()
        second = _save(reports_app.client, markdown="v2", replaces_report_id=first["id"]).json()
        detail = reports_app.client.get(f"{BASE}/{second['id']}").json()
        assert detail["markdown"] == "v2"
        assert [row["id"] for row in detail["versions"]] == [first["id"], second["id"]]
        assert [row["version"] for row in detail["versions"]] == [1, 2]

    def test_download_headers_and_body(self, reports_app):
        saved = _save(reports_app.client, markdown="# Report\n\n`code`").json()
        response = reports_app.client.get(f"{BASE}/{saved['id']}/download")
        assert response.status_code == 200
        assert response.headers["content-type"] == "text/markdown; charset=utf-8"
        assert response.headers["content-disposition"] == (
            f'attachment; filename="pwnagent-report-{saved["id"]}.md"'
        )
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.text == "# Report\n\n`code`"

    def test_a_long_body_survives_the_round_trip(self, reports_app):
        body = "# Finding\n\n" + ("B" * 9000)
        saved = _save(reports_app.client, markdown=body).json()
        detail = reports_app.client.get(f"{BASE}/{saved['id']}").json()
        assert detail["markdown"] == body
        assert reports_app.client.get(f"{BASE}/{saved['id']}/download").text == body

    def test_validation_confirmed_from_real_triage(self, reports_app):
        finding = _add_finding(reports_app, confidence="confirmed", seq=1)
        saved = _save(reports_app.client, finding_ids=[finding]).json()
        detail = reports_app.client.get(f"{BASE}/{saved['id']}").json()
        assert (detail["validation"], detail["validation_label"]) == (
            VALIDATION_CONFIRMED,
            "Confirmed",
        )

    def test_validation_rejected_from_real_triage(self, reports_app):
        finding = _add_finding(reports_app, confidence="confirmed", verdict="false_positive", seq=2)
        saved = _save(reports_app.client, finding_ids=[finding]).json()
        detail = reports_app.client.get(f"{BASE}/{saved['id']}").json()
        assert (detail["validation"], detail["validation_label"]) == (
            "rejected",
            "Rejected",
        )

    def test_validation_true_positive_verdict_is_confirmed(self, reports_app):
        finding = _add_finding(
            reports_app, confidence="tentative", verdict="true_positive", seq=4
        )
        saved = _save(reports_app.client, finding_ids=[finding]).json()
        detail = reports_app.client.get(f"{BASE}/{saved['id']}").json()
        assert (detail["validation"], detail["validation_label"]) == (
            VALIDATION_CONFIRMED,
            "Confirmed",
        )

    def test_validation_uncertain_verdict_is_unvalidated(self, reports_app):
        finding = _add_finding(reports_app, confidence="confirmed", verdict="uncertain", seq=5)
        saved = _save(reports_app.client, finding_ids=[finding]).json()
        detail = reports_app.client.get(f"{BASE}/{saved['id']}").json()
        assert (detail["validation"], detail["validation_label"]) == (
            VALIDATION_UNVALIDATED,
            "Not validated",
        )

    def test_validation_unvalidated_when_the_finding_is_gone(self, reports_app):
        finding = _add_finding(reports_app, confidence="confirmed", seq=3)
        saved = _save(reports_app.client, finding_ids=[finding]).json()

        async def _delete() -> None:
            async with reports_app.scanner_engine.begin() as conn:
                await conn.exec_driver_sql("DELETE FROM findings WHERE id = ?", (finding,))

        asyncio.run(_delete())
        assert reports_app.client.get(f"{BASE}/{saved['id']}").json()["validation"] == (
            VALIDATION_UNVALIDATED
        )


# ── Board link through the REST board ────────────────────────────────────────


class TestBoardReportId:
    def test_board_task_publishes_report_id(self, reports_app):
        asyncio.run(_seed_task_row(reports_app.engine, "task-board"))
        saved = _save(reports_app.client, task_id="task-board").json()
        tasks = reports_app.client.get(
            "/api/v1/pwnagent/board", params={"run_id": "run-1"}
        ).json()["data"]
        assert len(tasks) == 2  # task-1 (fixture) + task-board
        matching = [task for task in tasks if task["id"] == "task-board"]
        assert matching[0]["report_id"] == saved["id"]

